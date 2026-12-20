//! Port of `lib/data/providers/ctfile.dart`.
//!
//! Official REST API: https://openapi.ctfile.com/ . Public shares use the
//! website API, which also reports guest restrictions and download wait times.
//! The optional website-login v4 path lives in `ctfile_web.rs`.
//!
//! Simplification: the Dart connector accepts an interactive captcha proof
//! callback (`openShare(..., proof:)`, `password(..., verifyCaptcha:)`). The
//! Rust `CloudConnector` trait has no proof parameter, so challenges are stored
//! here and reported as an error; callers can implement the hosted widget and
//! retry with a `CtfileCaptchaProof` through `open_share_with_proof` (inherent).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    CloudSpace, Credential, DownloadSpec, LinkKind, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgressCallback,
};
use wenxi_http::{HttpResult, JsonHttp};

use crate::common::*;
use crate::ctfile_captcha::CtfileCaptchaChallenge;
use crate::ctfile_web::CtfileWeb;
use crate::html::parse_html;

const REST: &str = "https://rest.ctfile.com/v1";
const WEB: &str = "https://webapi.ctfile.com";

fn ctfile_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
    headers.insert("Referer".to_string(), "https://www.ctfile.com/".to_string());
    headers
}

fn validate_ctfile_name(name: &str) -> AppResult<()> {
    require(
        !name.trim().is_empty()
            && !Regex::new(r"[/\\\x00-\x1f]").unwrap().is_match(name)
            && name != "."
            && name != "..",
        "文件名称无效",
    )
}

pub struct CtfileConnector {
    http: JsonHttp,
    web: CtfileWeb,
    share_access: Mutex<HashMap<String, String>>,
    share_challenges: Mutex<HashMap<String, CtfileCaptchaChallenge>>,
}

impl CtfileConnector {
    pub fn new(http: JsonHttp) -> Self {
        let web = CtfileWeb::new(http.clone());
        Self {
            http,
            web,
            share_access: Mutex::new(HashMap::new()),
            share_challenges: Mutex::new(HashMap::new()),
        }
    }

    fn checked(&self, response: &HttpResult) -> AppResult<Json> {
        self.http.checkpoint()?;
        if response.status == 401 {
            return Err(AppError::login_required("城通登录已过期，请重新登录"));
        }
        let data = response.json()?;
        let code = data.integer_or("code", -1);
        let message = if_empty(
            data.str("message"),
            if_empty(data.str("msg"), data.obj("file").str("message")),
        );
        if code == 401 {
            return Err(AppError::login_required(if_empty(
                message,
                "城通登录已过期，请重新登录",
            )));
        }
        if code == 423 {
            let kind = if_empty(
                data.obj("data").str("error_type"),
                data.obj("file").str("error_type"),
            );
            if kind.starts_with("captcha_") {
                return Err(AppError::new(
                    "此城通分享需要安全验证，请重新解析分享链接",
                ));
            }
            return Err(AppError::new(if_empty(
                message,
                "请输入正确的城通分享访问密码",
            )));
        }
        require(
            response.successful() && code == 200,
            if_empty(
                message,
                if code < 0 {
                    "城通响应缺少状态码，请稍后重试".to_string()
                } else {
                    format!("城通请求失败（{code}）")
                },
            ),
        )?;
        Ok(data)
    }

    fn session(credential: Option<&Credential>) -> AppResult<String> {
        let credential = credential
            .ok_or_else(|| AppError::login_required("请先登录城通网盘"))?;
        let raw = credential.primary();
        let value = strip_prefix_ci(raw.trim(), "cookie:")
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|| raw.trim().to_string());
        let plausible = Regex::new(r"^[A-Za-z0-9_-]{16,256}$")
            .unwrap()
            .is_match(&value)
            || cookie_pairs(&value).contains_key("ctfile_session");
        require(
            plausible,
            "请粘贴城通网盘的 Session Token 或含 ctfile_session 的 Cookie；也可使用邮箱密码或网页登录",
        )?;
        Ok(value)
    }

    async fn api(&self, path: &str, body: &Json, read: bool) -> AppResult<Json> {
        self.http.checkpoint()?;
        let value = Value::Object(body.clone());
        let response = if read {
            self.http
                .post_json_read(&format!("{REST}/{path}"), &value, &ctfile_headers())
                .await?
        } else {
            self.http
                .post_json(&format!("{REST}/{path}"), &value, &ctfile_headers())
                .await?
        };
        self.checked(&response)
    }

    pub async fn authenticate(
        &self,
        credential: &Credential,
    ) -> AppResult<(Credential, CloudAccount)> {
        if CtfileWeb::accepts(Some(credential)) {
            return self.web.authenticate(credential).await;
        }
        let session = Self::session(Some(credential))?;
        let profile = self
            .api(
                "user/info/profile",
                &as_json(&json!({"session": session})),
                true,
            )
            .await?;
        require(
            !profile.str("userid").is_empty(),
            "城通未返回账号标识，请重新登录",
        )?;
        let quota = self
            .api(
                "user/info/quota",
                &as_json(&json!({"session": Self::session(Some(credential))?})),
                true,
            )
            .await?;
        let nickname = if_empty(
            profile.str("nick_name"),
            if_empty(profile.str("username"), "城通用户"),
        );
        let account = CloudAccount::new(
            nickname.clone(),
            quota.integer("space_used"),
            quota.integer("max_storage"),
        );
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), profile.str("userid"));
        fields.insert("nickname".to_string(), nickname);
        Ok((credential.with_fields(fields), account))
    }

    fn number(id: &str, prefix: &str) -> AppResult<String> {
        let value = id.strip_prefix(prefix).unwrap_or(id);
        require(
            Regex::new(r"^\d+$").unwrap().is_match(value),
            "城通文件标识无效",
        )?;
        Ok(value.to_string())
    }

    fn file(&self, row: &Json, parent: &str) -> AppResult<CloudFile> {
        let id = row.str("key");
        require(
            Regex::new(r"^[fd]\d+$").unwrap().is_match(&id),
            "城通文件列表缺少有效标识",
        )?;
        require(!row.str("name").is_empty(), "城通未返回文件名称")?;
        let mut file = new_cloud_file(id.clone(), row.str("name"))
            .size(row.integer("size"))
            .directory(id.starts_with('d'))
            .parent(parent.to_string())
            .modified(row.str("date"))
            .thumbnail(row.str("imgsrc"));
        file.is_directory = id.starts_with('d');
        Ok(file)
    }

    fn share_key(link: &ParsedLink) -> String {
        format!(
            "{}/{}",
            LinkParser::share_id(CloudPlatform::Ctfile, &link.url).unwrap_or_default(),
            link.passcode.clone().unwrap_or_default()
        )
    }

    fn share_verification(&self, key: &str, info: &Json) -> AppError {
        let kind = info.str("captcha_type");
        if kind != "altcha" && kind != "turnstile" {
            return AppError::new("城通分享验证方式暂不支持，请在官网打开此链接");
        }
        let challenge = match CtfileCaptchaChallenge::new(
            &kind,
            "此城通分享需要安全验证，完成后将继续解析",
            true,
            ctfile_headers(),
        ) {
            Ok(value) => value,
            Err(error) => return error,
        };
        let message = challenge.message.clone();
        let mut challenges = self.share_challenges.lock().unwrap();
        if challenges.len() >= 64 {
            if let Some(first) = challenges.keys().next().cloned() {
                challenges.remove(&first);
            }
        }
        challenges.insert(key.to_string(), challenge);
        AppError::new(message)
    }

    async fn share_info(
        &self,
        link: &ParsedLink,
        parent: Option<&str>,
        proof: Option<&crate::ctfile_captcha::CtfileCaptchaProof>,
        access_pass: Option<&str>,
    ) -> AppResult<Json> {
        self.http.checkpoint()?;
        let id = LinkParser::share_id(CloudPlatform::Ctfile, &link.url)
            .ok_or_else(|| AppError::new("无法识别城通分享链接"))?;
        let parts: Vec<&str> = id.split('/').collect();
        let kind = parts.first().copied().unwrap_or("");
        let category = kind.chars().next().unwrap_or(' ');
        let parsed = Url::parse(&link.url).map_err(|_| AppError::new("无法识别城通分享链接"))?;
        let mut query_parameters: HashMap<String, String> = HashMap::new();
        for (key, value) in parsed.query_pairs() {
            query_parameters.insert(key.into_owned(), value.into_owned());
        }
        let subfolder: Option<String> = parent
            .map(str::to_string)
            .or_else(|| query_parameters.get("d").cloned());
        let key = Self::share_key(link);
        let mut verified = Json::new();
        let mut grant = self
            .share_access
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .or_else(|| access_pass.map(str::to_string))
            .unwrap_or_default();
        if proof.is_some() || !grant.is_empty() {
            if let Some(proof) = proof {
                let challenge = self.share_challenges.lock().unwrap().get(&key).cloned();
                let valid = challenge
                    .as_ref()
                    .map(|challenge| proof.belongs_to(challenge))
                    .unwrap_or(false);
                require(valid, "城通分享验证码已变化，请重新解析验证")?;
                self.share_challenges.lock().unwrap().remove(&key);
            }
            let kind_param = if category == 'f' {
                "file"
            } else if category == 'd' {
                "dir"
            } else {
                "share"
            };
            let folder_id = match subfolder.as_deref() {
                Some(value) => Self::number(value, "d")?,
                None => "0".to_string(),
            };
            let mut params: Vec<(String, String)> = vec![
                ("kind".to_string(), kind_param.to_string()),
                (
                    "id".to_string(),
                    parts.last().copied().unwrap_or("").to_string(),
                ),
                ("folder_id".to_string(), folder_id),
                (
                    "fk".to_string(),
                    query_parameters.get("fk").cloned().unwrap_or_default(),
                ),
                (
                    "passcode".to_string(),
                    link.passcode.clone().unwrap_or_default(),
                ),
                ("type_id".to_string(), "0".to_string()),
            ];
            if !grant.is_empty() {
                params.push(("access_pass".to_string(), grant.clone()));
            }
            if let Some(proof) = proof {
                params.extend(proof.fields());
            }
            let response = self
                .http
                .get(
                    &dart_query_pairs("https://urlapi.ctfile.com/api/v2/resource", &params),
                    &ctfile_headers(),
                )
                .await?;
            self.http.checkpoint()?;
            let result = response.json()?;
            if result.integer("code") == 423
                && result.obj("data").str("error_type").starts_with("captcha_")
            {
                self.share_access.lock().unwrap().remove(&key);
                return Err(self.share_verification(&key, &result.obj("data")));
            }
            let data = self.checked(&response)?.obj("data");
            verified = data.obj("file");
            require(!verified.is_empty(), "城通分享验证响应不完整")?;
            grant = if_empty(data.str("access_pass"), grant);
            require(!grant.is_empty(), "城通未返回分享验证凭据，请重新验证")?;
            let mut access = self.share_access.lock().unwrap();
            if access.len() >= 64 {
                if let Some(first) = access.keys().next().cloned() {
                    access.remove(&first);
                }
            }
            access.insert(key.clone(), grant.clone());
        }
        let mut params: Vec<(String, String)> = vec![
            ("path".to_string(), kind.to_string()),
            (
                category.to_string(),
                parts.last().copied().unwrap_or("").to_string(),
            ),
            (
                "passcode".to_string(),
                link.passcode.clone().unwrap_or_default(),
            ),
            ("url".to_string(), link.url.clone()),
        ];
        if !grant.is_empty() {
            params.push(("access_pass".to_string(), grant.clone()));
        }
        if category != 'f' {
            if let Some(subfolder) = &subfolder {
                params.push(("folder_id".to_string(), Self::number(subfolder, "d")?));
            }
            if let Some(fk) = query_parameters.get("fk") {
                params.push(("fk".to_string(), fk.clone()));
            }
        }
        let endpoint = if category == 'f' {
            "getfile.php"
        } else if category == 'd' {
            "getdir.php"
        } else {
            "getshare.php"
        };
        let response = self
            .http
            .get(
                &dart_query_pairs(&format!("{WEB}/{endpoint}"), &params),
                &ctfile_headers(),
            )
            .await?;
        self.http.checkpoint()?;
        let raw = response.json()?;
        if raw.integer("code") == 423
            && raw.obj("file").str("error_type").starts_with("captcha_")
        {
            self.share_access.lock().unwrap().remove(&key);
            return Err(self.share_verification(&key, &raw.obj("file")));
        }
        let data = self.checked(&response)?;
        require(
            data.get("file").map(|value| value.is_object()).unwrap_or(false),
            "城通分享响应不完整",
        )?;
        let mut out = data.obj("file");
        if !grant.is_empty() {
            out.insert("access_pass".to_string(), Value::String(grant));
        }
        if verified.integer("file_size_bytes") > 0 {
            out.insert(
                "file_size_bytes".to_string(),
                json!(verified.integer("file_size_bytes")),
            );
        }
        Ok(out)
    }

    fn shared_file(&self, info: &Json, parent: &str, token: &str) -> AppResult<CloudFile> {
        let id = format!("f{}", Self::number(&info.str("file_id"), "f")?);
        let name = if_empty(info.str("file_name"), info.str("name"));
        require(!name.is_empty(), "城通未返回文件名称")?;
        let size = info.integer_or(
            "file_size_bytes",
            info.integer_or("file_size", info.integer("size")),
        );
        let mut file = new_cloud_file(id, name)
            .size(size)
            .parent(parent.to_string())
            .modified(info.str("file_time"))
            .token(token.to_string());
        file.is_directory = false;
        Ok(file)
    }

    pub async fn open_share_with_proof(
        &self,
        link: &ParsedLink,
        proof: Option<&crate::ctfile_captcha::CtfileCaptchaProof>,
        access_pass: Option<&str>,
    ) -> AppResult<BrowseSession> {
        let info = self.share_info(link, None, proof, access_pass).await?;
        let single = LinkParser::share_id(CloudPlatform::Ctfile, &link.url)
            .map(|id| id.starts_with('f'))
            .unwrap_or(false);
        let root = if single {
            "d0".to_string()
        } else {
            format!(
                "d{}",
                Self::number(
                    &if info.str("folder_id").is_empty() {
                        "0".to_string()
                    } else {
                        info.str("folder_id")
                    },
                    "d",
                )?
            )
        };
        let title = if_empty(
            info.str("file_name"),
            if_empty(info.str("folder_name"), "城通分享"),
        );
        let mut session =
            BrowseSession::new(CloudPlatform::Ctfile, BrowseMode::Share, title, root)
                .with_link(link.clone());
        session
            .metadata
            .insert("single".to_string(), single.to_string());
        session.metadata.insert(
            "info".to_string(),
            serde_json::to_string(&Value::Object(info.clone())).unwrap_or_default(),
        );
        if !info.str("access_pass").is_empty() {
            session
                .metadata
                .insert("ctfileAccessPass".to_string(), info.str("access_pass"));
        }
        Ok(session)
    }

    async fn share_list(
        &self,
        session: &BrowseSession,
        parent: &str,
    ) -> AppResult<Vec<CloudFile>> {
        let link = session
            .source_link
            .clone()
            .ok_or_else(|| AppError::new("原分享链接缺失，请重新解析"))?;
        let info = serde_json::from_str::<Value>(&session.meta("info"))
            .ok()
            .map(|value| as_json(&value))
            .unwrap_or_default();
        if session.meta("single") == "true" {
            require(parent == session.root_id, "文件不属于此分享目录")?;
            return Ok(vec![self.shared_file(&info, parent, &link.url)?]);
        }
        let source = Url::parse(WEB)
            .and_then(|base| base.join(&info.str("url")))
            .map_err(|_| AppError::new("城通未返回有效目录地址"))?;
        require(
            source.scheme() == "https"
                && source.host_str() == Some("webapi.ctfile.com")
                && !source.path().is_empty()
                && source.path() != "/",
            "城通未返回有效目录地址",
        )?;
        let base = Url::parse(&link.url).map_err(|_| AppError::new("无法识别城通分享链接"))?;
        let mut result: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in 0..1000i64 {
            let response = self
                .http
                .get(
                    &dart_query(
                        source.as_str(),
                        &[
                            ("folder_id", Self::number(parent, "d")?),
                            ("iDisplayStart", result.len().to_string()),
                            ("iDisplayLength", "100".to_string()),
                            ("sEcho", (page + 1).to_string()),
                        ],
                    ),
                    &ctfile_headers(),
                )
                .await?;
            let data = response.json()?;
            require(
                response.successful()
                    && (data
                        .get("code")
                        .map(|value| value.is_null())
                        .unwrap_or(true)
                        || data.integer("code") == 200),
                if_empty(data.str("message"), "城通目录读取失败"),
            )?;
            let rows = data
                .get("aaData")
                .filter(|value| !value.is_null())
                .or_else(|| data.get("data"))
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("城通分享目录格式异常"))?;
            if rows.is_empty() {
                return Ok(result);
            }
            for raw in rows {
                let cells = raw
                    .as_array()
                    .ok_or_else(|| AppError::new("城通目录条目不完整"))?;
                require(cells.len() >= 2, "城通目录条目不完整")?;
                let joined = cells
                    .iter()
                    .map(|value| match value {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let doc = parse_html(&joined);
                let mut anchor = doc
                    .descendants(&|node| node.tag == "a" && node.attr("href").is_some())
                    .into_iter()
                    .find(|node| {
                        let href = node.attr("href").unwrap_or("");
                        match base.join(href) {
                            Ok(url) => {
                                matches!(url.scheme(), "http" | "https")
                                    && CloudPlatform::from_host(url.host_str().unwrap_or(""))
                                        == Some(CloudPlatform::Ctfile)
                                    && LinkParser::share_id(CloudPlatform::Ctfile, url.as_str())
                                        .is_some()
                            }
                            Err(_) => false,
                        }
                    });
                let input_id = doc
                    .descendants(&|node| node.tag == "input" && node.attr("value").is_some())
                    .into_iter()
                    .next()
                    .map(|node| node.attr("value").unwrap_or("").to_string())
                    .unwrap_or_default();
                let url: String;
                let id: String;
                let directory: bool;
                if let Some(found) = anchor {
                    url = base
                        .join(found.attr("href").unwrap_or(""))
                        .map_err(|_| AppError::new("城通目录缺少文件链接"))?
                        .to_string();
                    let share_id = LinkParser::share_id(CloudPlatform::Ctfile, &url)
                        .ok_or_else(|| AppError::new("城通目录缺少文件链接"))?;
                    directory = share_id.starts_with('d') || share_id.starts_with('s');
                    let prefix = if directory { "d" } else { "f" };
                    let last_segment = share_id.split('/').last().unwrap_or("");
                    let segments: Vec<&str> = last_segment.split('-').collect();
                    let chosen = if segments.len() >= 2 {
                        segments[1]
                    } else {
                        segments[0]
                    };
                    let pattern = format!("^{prefix}[1-9]\\d*$");
                    id = if Regex::new(&pattern).unwrap().is_match(&input_id) {
                        input_id.clone()
                    } else {
                        format!("{prefix}{}", Self::number(chosen, prefix)?)
                    };
                } else {
                    let call = Regex::new(
                        r#"^\s*load_subdir\(\s*(\d+)\s*,\s*['"]([a-zA-Z0-9]+)['"]\s*\)\s*;?\s*$"#,
                    )
                    .unwrap();
                    anchor = doc
                        .descendants(&|node| {
                            node.tag == "a"
                                && node
                                    .attr("onclick")
                                    .map(|value| call.is_match(value))
                                    .unwrap_or(false)
                        })
                        .into_iter()
                        .next();
                    let found = anchor.ok_or_else(|| AppError::new("城通目录缺少文件链接"))?;
                    let onclick = found.attr("onclick").unwrap_or("");
                    let caps = call
                        .captures(onclick)
                        .ok_or_else(|| AppError::new("城通目录缺少文件链接"))?;
                    let digits = caps[1].to_string();
                    let fk = caps[2].to_string();
                    id = format!("d{digits}");
                    require(
                        input_id.is_empty() || input_id == id,
                        "城通子目录标识不一致",
                    )?;
                    directory = true;
                    url = url_with_query_params(&link.url, &[("d", &digits), ("fk", &fk)])?;
                }
                require(seen.insert(id.clone()), "城通分享分页未前进，请重新解析")?;
                let title = anchor
                    .and_then(|node| node.attr("title"))
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| anchor.map(|node| node.text().trim().to_string()).unwrap_or_default());
                require(!title.is_empty(), "城通目录缺少文件名称")?;
                let mut file = new_cloud_file(id, title)
                    .parent(parent.to_string())
                    .directory(directory)
                    .token(url);
                file.is_directory = directory;
                result.push(file);
            }
            let total = data.integer_or(
                "iTotalDisplayRecords",
                data.integer_or("recordsFiltered", -1),
            );
            if total >= 0 && result.len() as i64 >= total {
                return Ok(result);
            }
        }
        Err(AppError::new("城通分享目录过大，请分目录浏览"))
    }

    fn ids(files: &[CloudFile]) -> AppResult<String> {
        require(!files.is_empty(), "请选择文件")?;
        let mut ids: Vec<String> = Vec::new();
        for file in files {
            require(
                Regex::new(r"^[fd][1-9]\d*$").unwrap().is_match(&file.id),
                "城通文件标识无效",
            )?;
            if !ids.contains(&file.id) {
                ids.push(file.id.clone());
            }
        }
        Ok(ids.join(","))
    }

    fn personal(session: &BrowseSession) -> AppResult<()> {
        require(
            session.mode == BrowseMode::Personal,
            "请在个人网盘中管理文件",
        )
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
        validate_ctfile_name(&source.name)?;
        if CtfileWeb::accepts(Some(credential)) {
            return self
                .web
                .upload(session, parent, source, credential, on_progress)
                .await;
        }
        report_progress(&on_progress, UploadPhase::Preparing, 0, source.size);
        let existing = self.list(session, parent, Some(credential)).await?;
        require(
            !existing.iter().any(|file| file.name == source.name),
            "城通目录已有同名文件，请重命名后上传",
        )?;
        let data = self
            .api(
                "public/file/upload",
                &as_json(&json!({
                    "session": Self::session(Some(credential))?,
                    "folder_id": Self::number(parent, "d")?,
                })),
                false,
            )
            .await?;
        let url = data.str("upload_url");
        let uri = Url::parse(&url).map_err(|_| AppError::new("城通上传地址无效"))?;
        require(
            uri.scheme() == "https"
                && uri.username().is_empty()
                && uri.password().is_none()
                && uri
                    .host_str()
                    .map(|host| host == "ctfile.com" || host.ends_with(".ctfile.com"))
                    .unwrap_or(false),
            "城通上传地址无效",
        )?;
        if let Some((_, max)) = uri.query_pairs().find(|(key, _)| key == "maxsize") {
            if let Ok(max) = max.parse::<i64>() {
                require(source.size <= max, "文件超过城通上传大小限制")?;
            }
        }
        let response = send_upload(
            &self.http,
            &url,
            "POST",
            source,
            0,
            source.size,
            &ctfile_headers(),
            Some(HashMap::new()),
            "file",
            None,
            true,
            false,
            &on_progress,
        )
        .await?;
        let result = response.json()?;
        if result.contains_key("code") {
            self.checked(&response)?;
        }
        let has_error = result
            .get("error")
            .map(|value| match value {
                Value::Null => false,
                Value::String(text) => !text.is_empty(),
                _ => true,
            })
            .unwrap_or(false);
        require(!has_error, "城通上传失败")?;
        let raw_id = result.str("file_id");
        let id = if raw_id.is_empty() {
            String::new()
        } else {
            format!("f{}", Self::number(&raw_id, "f")?)
        };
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
impl CloudConnector for CtfileConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Ctfile
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        Ok(self.authenticate(credential).await?.1)
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        self.open_share_with_proof(link, None, None).await
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        if CtfileWeb::accepts(Some(credential)) {
            return self.web.open(credential, None).await;
        }
        Self::session(Some(credential))?;
        Ok(BrowseSession::new(
            CloudPlatform::Ctfile,
            BrowseMode::Personal,
            "我的城通网盘",
            "d0",
        ))
    }

    async fn personal_spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        if CtfileWeb::accepts(Some(credential)) {
            self.web.spaces(credential).await
        } else {
            Ok(vec![CloudSpace { id: "legacy".to_string(), name: "公开空间".to_string() }])
        }
    }

    async fn open_personal_space(
        &self,
        space: &CloudSpace,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        if CtfileWeb::accepts(Some(credential)) {
            return self.web.open(credential, Some(space)).await;
        }
        require(space.id == "legacy", "城通存储空间不可用，请重新选择")?;
        self.open_personal(credential).await
    }

    fn destination_id(&self, session: &BrowseSession, parent_id: &str) -> String {
        if session.personal_space_id().is_empty() {
            parent_id.to_string()
        } else {
            format!("ctfile:{}:{}", session.personal_space_id(), parent_id)
        }
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if session.mode == BrowseMode::Share {
            return self.share_list(session, parent).await;
        }
        if CtfileWeb::accepts(credential) {
            return self.web.list(session, parent, credential.unwrap()).await;
        }
        let mut result: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for _ in 0..1000 {
            let data = self
                .api(
                    "public/file/list",
                    &as_json(&json!({
                        "session": Self::session(credential)?,
                        "folder_id": format!("d{}", Self::number(parent, "d")?),
                        "start": result.len(),
                        "filter": "all",
                        "orderby": "old",
                    })),
                    true,
                )
                .await?;
            let raw = data
                .get("results")
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("城通文件列表响应不完整"))?;
            let batch = data.list("results");
            require(batch.len() == raw.len(), "城通文件列表响应不完整")?;
            if batch.is_empty() {
                return Ok(result);
            }
            for row in batch.iter() {
                let file = self.file(row, parent)?;
                require(seen.insert(file.id.clone()), "城通分页未前进，请刷新文件列表")?;
                result.push(file);
            }
        }
        Err(AppError::new("城通目录过大，请分目录浏览"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "文件夹不能直接下载")?;
        if session.mode == BrowseMode::Personal && CtfileWeb::accepts(credential) {
            return self
                .web
                .download(session, file, credential.unwrap())
                .await;
        }
        let data: Json;
        let mut expected_size = file.size;
        if session.mode == BrowseMode::Share {
            let original = session
                .source_link
                .clone()
                .ok_or_else(|| AppError::new("原分享链接缺失，请重新解析"))?;
            let link = if file.token.is_empty() {
                original.clone()
            } else {
                let passcode = LinkParser::parse(&file.token)
                    .into_iter()
                    .next()
                    .and_then(|parsed| parsed.passcode)
                    .or_else(|| original.passcode.clone());
                ParsedLink::new(file.token.clone(), file.token.clone(), LinkKind::CloudShare)
                    .with_platform(Some(CloudPlatform::Ctfile))
                    .with_passcode(passcode)
            };
            let access_pass = session.meta("ctfileAccessPass");
            let info = self
                .share_info(
                    &link,
                    None,
                    None,
                    if access_pass.is_empty() {
                        None
                    } else {
                        Some(access_pass.as_str())
                    },
                )
                .await?;
            let fresh = self.shared_file(&info, &file.parent_id, "")?;
            require(
                fresh.id == file.id && (file.size <= 0 || fresh.size == file.size),
                "城通返回的文件与所选文件不一致，请重新解析",
            )?;
            expected_size = fresh.size;
            let wait = info.integer("wait_seconds");
            require(
                (0..=300).contains(&wait),
                "城通要求等待较长时间，请稍后重试",
            )?;
            if wait > 0 {
                tokio::time::sleep(Duration::from_secs(wait as u64)).await;
            }
            require(
                !info.str("file_chk").is_empty() && !info.str("userid").is_empty(),
                "城通未返回下载凭据",
            )?;
            let response = self
                .http
                .get(
                    &dart_query(
                        &format!("{WEB}/get_down_url.php"),
                        &[
                            ("uid", info.str("userid")),
                            ("fid", Self::number(&file.id, "f")?),
                            ("file_chk", info.str("file_chk")),
                            ("start_time", info.integer("start_time").to_string()),
                            ("wait_seconds", wait.to_string()),
                        ],
                    ),
                    &ctfile_headers(),
                )
                .await?;
            data = self.checked(&response)?;
            require(
                expected_size <= 0 || data.integer_or("file_size", expected_size) == expected_size,
                "城通下载响应的文件大小不一致",
            )?;
            expected_size = data.integer_or("file_size", expected_size);
            require(expected_size > 0, "城通未返回原文件大小，请稍后重试")?;
        } else {
            data = self
                .api(
                    "public/file/fetch_url",
                    &as_json(&json!({
                        "session": Self::session(credential)?,
                        "file_id": Self::number(&file.id, "f")?,
                    })),
                    true,
                )
                .await?;
        }
        let address = if_empty(data.str("download_url"), data.str("downurl"));
        checked_cloud_url(&address, "城通未返回有效下载地址")?;
        Ok(DownloadSpec {
            url: address,
            file_name: file.name.clone(),
            expected_size,
            headers: ctfile_headers(),
            profile: Some("ctfile".to_string()),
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
        Self::personal(session)?;
        validate_ctfile_name(name)?;
        if CtfileWeb::accepts(Some(credential)) {
            let data = self
                .web
                .in_space(
                    session,
                    credential,
                    "file/manage/create-folder",
                    &as_json(&json!({
                        "folder_id": format!("d{}", Self::number(parent, "d")?),
                        "name": name,
                    })),
                    false,
                )
                .await?;
            return Ok(new_cloud_file(
                format!("d{}", Self::number(&data.str("folder_id"), "d")?),
                name,
            )
            .directory(true)
            .parent(parent.to_string()));
        }
        let data = self
            .api(
                "public/folder/create",
                &as_json(&json!({
                    "session": Self::session(Some(credential))?,
                    "folder_id": Self::number(parent, "d")?,
                    "name": name,
                })),
                false,
            )
            .await?;
        Ok(new_cloud_file(
            format!("d{}", Self::number(&data.str("folder_id"), "d")?),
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
        validate_ctfile_name(name)?;
        Self::ids(std::slice::from_ref(file))?;
        if CtfileWeb::accepts(Some(credential)) {
            let data = self
                .web
                .in_space(
                    session,
                    credential,
                    "file/manage/rename",
                    &as_json(&json!({
                        "id": file.id,
                        "name": name,
                        "is_rename": 1,
                    })),
                    false,
                )
                .await?;
            return self.web.complete(credential, &data).await;
        }
        let kind = if file.is_directory { "folder" } else { "file" };
        let mut body = Json::new();
        body.insert(
            "session".to_string(),
            json!(Self::session(Some(credential))?),
        );
        body.insert(
            if file.is_directory { "folder_id" } else { "file_id" }.to_string(),
            json!(Self::number(&file.id, if file.is_directory { "d" } else { "f" })?),
        );
        body.insert("name".to_string(), json!(name));
        if file.is_directory {
            body.insert("is_rename".to_string(), json!(true));
        }
        self.api(&format!("public/{kind}/modify_meta"), &body, false)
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
        if CtfileWeb::accepts(Some(credential)) {
            let parts: Vec<&str> = target.split(':').collect();
            let folder = if parts.len() == 3 && parts[0] == "ctfile" {
                parts[2].to_string()
            } else {
                target.to_string()
            };
            let workspace = if parts.len() == 3 && parts[0] == "ctfile" {
                parts[1].to_string()
            } else {
                session.personal_space_id()
            };
            require(
                workspace.is_empty()
                    || Regex::new(r"^[1-9]\d*$").unwrap().is_match(&workspace),
                "城通目标空间标识无效",
            )?;
            require(
                !(workspace == session.personal_space_id()
                    && files.iter().any(|file| file.id == folder)),
                "不能移动到文件夹自身",
            )?;
            let mut body = as_json(&json!({
                "ids": Self::ids(files)?,
                "target_folder_id": format!("d{}", Self::number(&folder, "d")?),
            }));
            if !workspace.is_empty() {
                body.insert("target_workspace_id".to_string(), json!(workspace));
            }
            let data = self
                .web
                .in_space(session, credential, "file/manage/move", &body, false)
                .await?;
            return self.web.complete(credential, &data).await;
        }
        require(
            !files.iter().any(|file| file.id == target),
            "不能移动到文件夹自身",
        )?;
        self.api(
            "public/file/move",
            &as_json(&json!({
                "session": Self::session(Some(credential))?,
                "ids": Self::ids(files)?,
                "folder_id": Self::number(target, "d")?,
            })),
            false,
        )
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
        if CtfileWeb::accepts(Some(credential)) {
            let data = self
                .web
                .in_space(
                    session,
                    credential,
                    "file/manage/delete",
                    &as_json(&json!({"ids": Self::ids(files)?})),
                    false,
                )
                .await?;
            return self.web.complete(credential, &data).await;
        }
        self.api(
            "public/file/delete",
            &as_json(&json!({
                "session": Self::session(Some(credential))?,
                "ids": Self::ids(files)?,
            })),
            false,
        )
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
        require(
            files.len() == 1,
            "城通请逐个分享文件，或将多个文件放入文件夹后分享",
        )?;
        require(
            options.expiry_days.is_none()
                && options.passcode.as_deref().unwrap_or("").is_empty(),
            "城通分享使用账号默认提取码和有效期，请在城通官网设置",
        )?;
        if CtfileWeb::accepts(Some(credential)) {
            Self::ids(files)?;
            return self.web.share(session, &files[0], credential).await;
        }
        let data = self
            .api(
                "public/file/share",
                &as_json(&json!({
                    "session": Self::session(Some(credential))?,
                    "ids": Self::ids(files)?,
                })),
                false,
            )
            .await?;
        let rows = data.list("results");
        require(
            rows.len() == 1 && rows[0].str("key") == files[0].id,
            "城通分享结果与所选文件不一致",
        )?;
        let links = LinkParser::parse(&rows[0].str("weblink"));
        require(
            links.len() == 1
                && links[0].platform == Some(CloudPlatform::Ctfile)
                && links[0].kind == LinkKind::CloudShare,
            "城通未返回有效分享链接",
        )?;
        Ok(ShareCreation::new(
            links[0].url.clone(),
            links[0].passcode.clone().unwrap_or_default(),
            files[0].name.clone(),
        ))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new(
            "城通暂不支持转存到指定目录，请下载或在官网转存",
        ))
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
