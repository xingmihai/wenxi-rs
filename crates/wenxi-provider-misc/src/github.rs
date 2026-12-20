//! GitHub connector. Port of `lib/data/providers/github.dart`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::github::{GitHubLink, GitHubLocation, GitHubNodeKind};
use wenxi_core::github_acceleration::GitHubAcceleration;
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, Credential,
    DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadProgressCallback};
use wenxi_http::{headers as http_headers, HttpResult, JsonHttp, RequestBody};

use crate::helpers::{
    encode_component, normalize_github_token, query_pairs, StringExt,
};

pub(crate) const USER_AGENT: &str = "AsterLink-GitHub/1.0";
pub(crate) const API_VERSION: &str = "2022-11-28";
pub(crate) const CODE_UPLOAD_LIMIT: i64 = 100 * 1024 * 1024;
pub(crate) const ASSET_UPLOAD_LIMIT: i64 = 2 * 1024 * 1024 * 1024;

pub type AccelerationFactory = Arc<dyn Fn() -> GitHubAcceleration + Send + Sync>;

/// `GitHubConnector`.
pub struct GitHubConnector {
    pub(crate) http: JsonHttp,
    pub(crate) acceleration: Option<AccelerationFactory>,
    pub(crate) writes: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl GitHubConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            acceleration: None,
            writes: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn with_acceleration(mut self, acceleration: AccelerationFactory) -> Self {
        self.acceleration = Some(acceleration);
        self
    }

    pub(crate) fn encode(value: &str) -> String {
        encode_component(value)
    }

    pub(crate) fn encode_path(value: &str) -> String {
        value
            .split('/')
            .map(encode_component)
            .collect::<Vec<_>>()
            .join("/")
    }

    pub(crate) fn base(n: &GitHubLocation) -> String {
        format!(
            "/repos/{}/{}",
            encode_component(&n.owner),
            encode_component(&n.repo)
        )
    }

    pub(crate) fn info(file: &CloudFile) -> Json {
        serde_json::from_str::<Value>(&file.token)
            .map(|v| as_json(&v))
            .unwrap_or_default()
    }

    pub(crate) fn headers(
        &self,
        credential: Option<&Credential>,
        accept: Option<&str>,
    ) -> AppResult<HashMap<String, String>> {
        let mut headers = http_headers(&[
            ("User-Agent", USER_AGENT),
            ("Accept", accept.unwrap_or("application/vnd.github+json")),
            ("X-GitHub-Api-Version", API_VERSION),
        ]);
        if let Some(c) = credential {
            let token = normalize_github_token(&c.primary())?;
            headers.insert("Authorization".to_string(), format!("Bearer {token}"));
        }
        Ok(headers)
    }

    pub(crate) async fn request(
        &self,
        method: &str,
        path: &str,
        credential: Option<&Credential>,
        query: &[(String, String)],
        body: Option<RequestBody>,
        accept_status: &[u16],
    ) -> AppResult<HttpResult> {
        let mut url = query_pairs(&format!("https://api.github.com{path}"), query);
        let content_type = if body.is_some() {
            Some("application/json; charset=utf-8")
        } else {
            None
        };
        for redirects in 0..=3 {
            self.http.checkpoint()?;
            let headers = self.headers(credential, None)?;
            let result = self
                .http
                .request(
                    method,
                    &url,
                    body.clone(),
                    &headers,
                    false,
                    content_type,
                )
                .await?;
            self.http.checkpoint()?;
            if method == "GET"
                && matches!(result.status, 301 | 302 | 307 | 308)
                && redirects < 3
            {
                let location = result.header("location");
                let next = url::Url::parse(&url)
                    .ok()
                    .and_then(|base| base.join(&location).ok())
                    .ok_or_else(|| AppError::new("GitHub 返回了无效的接口跳转"))?;
                let valid = next.scheme() == "https"
                    && next.host_str() == Some("api.github.com")
                    && next.port_or_known_default() == Some(443)
                    && next.username().is_empty()
                    && next.password().is_none();
                require(valid, "GitHub 返回了无效的接口跳转")?;
                url = next.to_string();
                continue;
            }
            if !accept_status.contains(&result.status) {
                self.check(&result)?;
            }
            return Ok(result);
        }
        Err(AppError::new("GitHub 返回了无效的接口跳转"))
    }

    pub(crate) fn check(&self, r: &HttpResult) -> AppResult<()> {
        if r.successful() {
            return Ok(());
        }
        if r.status == 401 {
            return Err(AppError::login_required(
                "GitHub 访问令牌无效或已过期，请重新登录",
            ));
        }
        if r.status == 429
            || (r.status == 403
                && (r.header("x-ratelimit-remaining") == "0"
                    || !r.header("retry-after").is_empty()))
        {
            return Err(AppError::new(
                "GitHub 请求次数已达上限，请稍后再试；登录后可提高额度",
            ));
        }
        if r.status == 403 {
            return Err(AppError::new(
                "GitHub 拒绝操作，请检查令牌的仓库权限、组织授权或分支保护规则；修改工作流还需 Workflows 写入权限",
            ));
        }
        if r.status == 404 {
            return Err(AppError::new(
                "GitHub 仓库或文件不存在，或当前令牌无权访问",
            ));
        }
        if r.status == 409 || r.status == 422 {
            return Err(AppError::new(
                "GitHub 未接受本次修改：可能有同名文件、分支已更新或受保护，请刷新后重试",
            ));
        }
        if r.status == 413 {
            return Err(AppError::new(
                "文件超过 GitHub 上传大小限制，请使用 Releases 附件",
            ));
        }
        Err(AppError::new(format!(
            "GitHub 请求失败（HTTP {}），请稍后重试",
            r.status
        )))
    }

    pub(crate) async fn get_json(
        &self,
        path: &str,
        credential: Option<&Credential>,
        query: &[(String, String)],
    ) -> AppResult<Json> {
        self.request("GET", path, credential, query, None, &[])
            .await?
            .json()
    }

    pub(crate) async fn pages(
        &self,
        path: &str,
        credential: Option<&Credential>,
        query: &[(String, String)],
    ) -> AppResult<Vec<Json>> {
        let mut result = Vec::new();
        for page in 1..=100 {
            let mut params = query.to_vec();
            params.push(("per_page".to_string(), "100".to_string()));
            params.push(("page".to_string(), page.to_string()));
            let response = self
                .request("GET", path, credential, &params, None, &[])
                .await?;
            let raw: Value = serde_json::from_str(&response.body)
                .map_err(|_| AppError::new("GitHub 文件列表格式异常"))?;
            let Value::Array(items) = raw else {
                return Err(AppError::new("GitHub 文件列表格式异常"));
            };
            let rows: Vec<Json> = items.iter().map(as_json).collect();
            let count = rows.len();
            result.extend(rows);
            if count < 100 && !response.header("link").contains("rel=\"next\"") {
                return Ok(result);
            }
        }
        Err(AppError::new(
            "GitHub 列表超过一万项，请通过具体仓库链接打开",
        ))
    }

    pub(crate) async fn repository(
        &self,
        n: &GitHubLocation,
        credential: Option<&Credential>,
    ) -> AppResult<Json> {
        require(!n.repo.is_empty(), "请先打开 GitHub 仓库")?;
        self.get_json(&Self::base(n), credential, &[]).await
    }

    pub(crate) fn repo_node(repo: &Json, authenticated: bool) -> GitHubLocation {
        let mut node = GitHubLocation::new(
            GitHubNodeKind::Repository,
            repo.obj("owner").str("login"),
        );
        node.repo = repo.str("name");
        node.r#ref = repo.str("default_branch").if_empty("main");
        node.writable = authenticated
            && repo.obj("permissions").boolean("push")
            && !repo.boolean("archived")
            && !repo.boolean("disabled");
        node
    }

    async fn authenticate(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let user = self.get_json("/user", Some(credential), &[]).await?;
        require(
            !user.str("id").is_empty() && GitHubLocation::valid_owner(&user.str("login")),
            "GitHub 未返回有效的账号信息",
        )?;
        Ok(CloudAccount::new(
            user.str("name").trim().to_string().if_empty(user.str("login")),
            0,
            0,
        ))
    }

    pub(crate) fn session(
        &self,
        root: &GitHubLocation,
        credential: Option<&Credential>,
        title: Option<String>,
    ) -> BrowseSession {
        let mut metadata = HashMap::new();
        metadata.insert(
            "githubAuthenticated".to_string(),
            format!("{}", credential.is_some()),
        );
        BrowseSession {
            platform: CloudPlatform::Github,
            mode: BrowseMode::Share,
            title: title.unwrap_or_else(|| root.repository()),
            root_id: root.id(),
            metadata,
            source_link: None,
        }
    }

    pub(crate) async fn resolve_ref(
        &self,
        n: &GitHubLocation,
        raw: &[String],
        credential: Option<&Credential>,
    ) -> AppResult<(String, String, bool)> {
        let mut parts = raw.to_vec();
        let mut explicit_branch: Option<bool> = None;
        if parts.len() >= 2 && parts[0] == "refs" && (parts[1] == "heads" || parts[1] == "tags") {
            explicit_branch = Some(parts[1] == "heads");
            parts.drain(0..2);
        }
        require(!parts.is_empty(), "GitHub 链接缺少分支或文件路径")?;
        let joined = parts.join("/");
        require(GitHubLocation::valid_path(&joined), "GitHub 文件路径无效")?;
        let mut matches: Vec<(String, bool)> = Vec::new();
        if explicit_branch != Some(false) {
            for row in self
                .pages(&format!("{}/branches", Self::base(n)), credential, &[])
                .await?
            {
                let name = row.str("name");
                if joined == name || joined.starts_with(&format!("{name}/")) {
                    matches.push((name, true));
                }
            }
        }
        if explicit_branch != Some(true) {
            for row in self
                .pages(&format!("{}/tags", Self::base(n)), credential, &[])
                .await?
            {
                let name = row.str("name");
                if joined == name || joined.starts_with(&format!("{name}/")) {
                    matches.push((name, false));
                }
            }
        }
        matches.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        if let Some((reference, branch)) = matches.first() {
            let path = if joined == *reference {
                String::new()
            } else {
                joined[reference.len() + 1..].to_string()
            };
            return Ok((reference.clone(), path, *branch));
        }
        require(
            explicit_branch.is_none()
                && Regex::new(r"^[0-9a-fA-F]{40,64}$")
                    .unwrap()
                    .is_match(&parts[0]),
            "GitHub 分支或标签不存在，请检查链接",
        )?;
        Ok((parts[0].clone(), parts[1..].join("/"), false))
    }

    pub(crate) fn folder(
        n: &GitHubLocation,
        name: &str,
        parent: &str,
        modified: &str,
        info: Json,
    ) -> CloudFile {
        CloudFile::new(n.id(), name)
            .parent(parent)
            .directory(true)
            .modified(modified)
            .token(serde_json::to_string(&Value::Object(info)).unwrap_or_else(|_| "{}".to_string()))
    }

    pub(crate) fn asset_file(
        parent: &GitHubLocation,
        a: &Json,
        parent_id: Option<&str>,
    ) -> CloudFile {
        let digest_raw = a.str("digest");
        let digest: Vec<&str> = digest_raw.split(':').collect();
        let mut node = parent.clone();
        node.kind = GitHubNodeKind::Asset;
        node.asset_id = a.str("id");
        let mut token = Json::new();
        token.insert("name".into(), json!(a.str("name")));
        token.insert("state".into(), json!(a.str("state")));
        let mut file = CloudFile::new(node.id(), a.str("name"))
            .size(a.integer("size"))
            .parent(parent_id.unwrap_or(&parent.id()))
            .modified(a.str("updated_at"))
            .token(serde_json::to_string(&Value::Object(token)).unwrap_or_else(|_| "{}".to_string()));
        if digest.len() == 2 && digest[0] == "sha256" {
            file.hash_type = Some("sha256".to_string());
            file.hash_value = Some(digest[1].to_string());
        }
        file
    }

    pub(crate) fn archive_file(n: &GitHubLocation, parent: &str) -> CloudFile {
        let mut node = n.clone();
        node.kind = GitHubNodeKind::Archive;
        node.path.clear();
        node.asset_id.clear();
        let safe_ref = Regex::new(r"[^A-Za-z0-9_.-]")
            .unwrap()
            .replace_all(&n.r#ref, "_");
        CloudFile::new(node.id(), format!("{}-{safe_ref}.zip", n.repo)).parent(parent)
    }

    pub(crate) async fn snapshot(
        &self,
        n: &GitHubLocation,
        credential: Option<&Credential>,
    ) -> AppResult<Option<GitHubSnapshot>> {
        require(!n.r#ref.is_empty(), "GitHub 分支信息缺失")?;
        let ref_path = if n.branch {
            format!("heads/{}", n.r#ref)
        } else {
            n.r#ref.clone()
        };
        let path = format!("{}/commits/{}", Self::base(n), Self::encode_path(&ref_path));
        let response = self
            .request("GET", &path, credential, &[], None, &[409])
            .await?;
        if response.status == 409 {
            if let Ok(j) = response.json() {
                if j.str("message").to_lowercase().contains("empty") {
                    return Ok(None);
                }
            }
        }
        self.check(&response)?;
        let data = response.json()?;
        let commit = data.str("sha");
        let tree = data.obj("commit").obj("tree").str("sha");
        require(
            !commit.is_empty() && !tree.is_empty(),
            "GitHub 未返回完整的提交信息",
        )?;
        Ok(Some(GitHubSnapshot { commit, tree }))
    }

    pub(crate) async fn tree(
        &self,
        n: &GitHubLocation,
        sha: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<Json>> {
        let data = self
            .get_json(
                &format!("{}/git/trees/{}", Self::base(n), Self::encode(sha)),
                credential,
                &[],
            )
            .await?;
        require(
            !data.boolean("truncated"),
            "GitHub 目录过大，列表被截断，请在网页查看后分目录管理",
        )?;
        Ok(data.list("tree"))
    }

    pub(crate) async fn entry_at(
        &self,
        n: &GitHubLocation,
        snapshot: &GitHubSnapshot,
        path: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Option<Json>> {
        let mut sha = snapshot.tree.clone();
        if path.is_empty() {
            let mut entry = Json::new();
            entry.insert("sha".into(), json!(sha));
            entry.insert("type".into(), json!("tree"));
            entry.insert("mode".into(), json!("040000"));
            return Ok(Some(entry));
        }
        let parts: Vec<&str> = path.split('/').collect();
        for (index, part) in parts.iter().enumerate() {
            let children = self.tree(n, &sha, credential).await?;
            let found = children
                .into_iter()
                .find(|e| e.str("path") == *part);
            let Some(found) = found else {
                return Ok(None);
            };
            if index == parts.len() - 1 {
                return Ok(Some(found));
            }
            require(
                found.str("type") == "tree",
                "GitHub 父目录已变化，请刷新文件列表",
            )?;
            sha = found.str("sha");
        }
        Ok(None)
    }

    async fn code_files(
        &self,
        n: &GitHubLocation,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let snapshot = self.snapshot(n, credential).await?;
        let Some(snapshot) = snapshot else {
            require(n.path.is_empty(), "GitHub 仓库为空，此目录尚不存在")?;
            return Ok(Vec::new());
        };
        let entry = self.entry_at(n, &snapshot, &n.path, credential).await?;
        let entry = entry.filter(|e| e.str("type") == "tree");
        require(
            entry.is_some(),
            "GitHub 目录不存在或已被移动，请刷新",
        )?;
        let entry = entry.unwrap();
        let mut files = Vec::new();
        for e in self.tree(n, &entry.str("sha"), credential).await? {
            let is_dir = e.str("type") == "tree";
            let mut node = n.clone();
            node.kind = if is_dir {
                GitHubNodeKind::Code
            } else {
                GitHubNodeKind::File
            };
            node.path = if n.path.is_empty() {
                e.str("path")
            } else {
                format!("{}/{}", n.path, e.str("path"))
            };
            let mut token = Json::new();
            token.insert("sha".into(), json!(e.str("sha")));
            token.insert("type".into(), json!(e.str("type")));
            token.insert("mode".into(), json!(e.str("mode")));
            files.push(
                CloudFile::new(node.id(), e.str("path"))
                    .size(e.integer("size"))
                    .directory(is_dir)
                    .parent(n.id())
                    .token(
                        serde_json::to_string(&Value::Object(token))
                            .unwrap_or_else(|_| "{}".to_string()),
                    ),
            );
        }
        Ok(files)
    }

    pub(crate) fn manageable(
        session: &BrowseSession,
        node: Option<&GitHubLocation>,
    ) -> bool {
        session.platform == CloudPlatform::Github
            && session.can_manage_files()
            && node.map(|n| n.writable).unwrap_or(false)
    }

    fn download_url(url: &str) -> bool {
        let Ok(uri) = url::Url::parse(url) else {
            return false;
        };
        let host = uri.host_str().unwrap_or("").to_lowercase();
        uri.scheme() == "https"
            && uri.port_or_known_default() == Some(443)
            && uri.username().is_empty()
            && uri.password().is_none()
            && matches!(
                host.as_str(),
                "github.com"
                    | "raw.githubusercontent.com"
                    | "codeload.github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
    }

    async fn redirect_download(
        &self,
        path: &str,
        credential: Option<&Credential>,
        accept: &str,
    ) -> AppResult<String> {
        let url = format!(
            "https://api.github.com{path}?download=1&_={}",
            chrono::Utc::now().timestamp_millis()
        );
        let headers = self.headers(credential, Some(accept))?;
        let response = self.http.peek(&url, &headers, 1024, false).await?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response.header("location");
            require(
                Self::download_url(&location),
                "GitHub 未返回有效的下载地址",
            )?;
            return Ok(location);
        }
        self.check(&response)?;
        Err(AppError::new("GitHub 尚未返回附件直链，请稍后重试"))
    }
}

/// Extract `(latest, download, tag)` from a GitHub `releases` link tail.
pub(crate) fn parse_release_tail(tail: &[String]) -> AppResult<(bool, bool, String)> {
    let Some(first) = tail.first() else {
        return Err(AppError::new("GitHub 附件链接缺少文件名"));
    };
    let latest = first == "latest";
    let download = first == "download" || (latest && tail.len() > 1 && tail[1] == "download");
    require(!download || tail.len() >= 3, "GitHub 附件链接缺少文件名")?;
    // Dart: tail.skip(1).take(tail.length - (download ? 2 : 1))
    let end = if download { tail.len() - 1 } else { tail.len() };
    let tag = if end > 1 {
        tail[1..end].join("/")
    } else {
        String::new()
    };
    Ok((latest, download, tag))
}

/// `_GitHubSnapshot`.
#[derive(Debug, Clone)]
pub struct GitHubSnapshot {
    pub commit: String,
    pub tree: String,
}

#[async_trait]
impl CloudConnector for GitHubConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Github
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        self.authenticate(credential).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let c = credential;
        let uri = url::Url::parse(&link.url)
            .map_err(|_| AppError::new("不支持此 GitHub 链接，请使用账号、仓库、代码或 Releases 链接"))?;
        let Some(p) = GitHubLink::parse(&uri) else {
            return Err(AppError::new(
                "不支持此 GitHub 链接，请使用账号、仓库、代码或 Releases 链接",
            ));
        };
        if p.route == "owner" {
            let user = self
                .get_json(
                    &format!("/users/{}", Self::encode(&p.owner)),
                    c,
                    &[],
                )
                .await?;
            let login = user.str("login");
            let node = GitHubLocation::new(GitHubNodeKind::Owner, login.clone());
            return Ok(self.session(&node, c, Some(format!("GitHub · {login}"))));
        }
        let repo_location = GitHubLocation {
            kind: GitHubNodeKind::Repository,
            owner: p.owner.clone(),
            repo: p.repo.clone(),
            r#ref: String::new(),
            path: String::new(),
            release_id: String::new(),
            asset_id: String::new(),
            branch: true,
            writable: false,
        };
        let repo = self.repository(&repo_location, c).await?;
        let root = Self::repo_node(&repo, c.is_some());
        if p.route == "repository" {
            return Ok(self.session(&root, c, None));
        }
        if p.route == "tree" || p.route == "blob" {
            let (reference, path, branch) = self.resolve_ref(&root, &p.tail, c).await?;
            require(
                p.route != "blob" || !path.is_empty(),
                "GitHub 链接缺少文件名",
            )?;
            let mut node = root.clone();
            node.kind = if p.route == "tree" {
                GitHubNodeKind::Code
            } else {
                GitHubNodeKind::File
            };
            node.r#ref = reference;
            node.path = path;
            node.branch = branch;
            return Ok(self.session(&node, c, None));
        }
        if p.route == "archive" {
            let mut tail = p.tail.clone();
            if let Some(last) = tail.last_mut() {
                if let Some(stripped) = last.strip_suffix(".zip") {
                    *last = stripped.to_string();
                }
            }
            let (reference, path, branch) = self.resolve_ref(&root, &tail, c).await?;
            require(path.is_empty(), "GitHub 源码压缩包链接无效")?;
            let mut node = root.clone();
            node.kind = GitHubNodeKind::Archive;
            node.r#ref = reference;
            node.branch = branch;
            return Ok(self.session(&node, c, None));
        }
        if p.tail.is_empty() {
            let mut node = root.clone();
            node.kind = GitHubNodeKind::Releases;
            return Ok(self.session(&node, c, None));
        }
        let (latest, download, tag) = parse_release_tail(&p.tail)?;
        let release_path = if latest {
            format!("{}/releases/latest", Self::base(&root))
        } else {
            format!(
                "{}/releases/tags/{}",
                Self::base(&root),
                Self::encode(&tag)
            )
        };
        let release = self.get_json(&release_path, c, &[]).await?;
        let mut node = root.clone();
        node.kind = GitHubNodeKind::Release;
        node.release_id = release.str("id");
        node.r#ref = release.str("tag_name");
        node.branch = false;
        if !download {
            return Ok(self.session(&node, c, None));
        }
        let assets = self
            .pages(
                &format!("{}/releases/{}/assets", Self::base(&root), node.release_id),
                c,
                &[],
            )
            .await?;
        let target_name = p.tail.last().cloned().unwrap_or_default();
        let asset = assets.iter().find(|a| a.str("name") == target_name);
        require(asset.is_some(), "GitHub 发布中没有此附件")?;
        let mut asset_node = node.clone();
        asset_node.kind = GitHubNodeKind::Asset;
        asset_node.asset_id = asset.unwrap().str("id");
        Ok(self.session(&asset_node, c, None))
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let saved = credential.field("username");
        let login = if GitHubLocation::valid_owner(&saved) {
            saved
        } else {
            self.get_json("/user", Some(credential), &[])
                .await?
                .str("login")
        };
        require(GitHubLocation::valid_owner(&login), "GitHub 账号信息无效")?;
        let node = GitHubLocation::new(GitHubNodeKind::Account, login.clone());
        let mut metadata = HashMap::new();
        metadata.insert("githubAuthenticated".to_string(), "true".to_string());
        Ok(BrowseSession {
            platform: CloudPlatform::Github,
            mode: BrowseMode::Personal,
            title: format!("GitHub · {login}"),
            root_id: node.id(),
            metadata,
            source_link: None,
        })
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        require(
            session.platform == CloudPlatform::Github,
            "GitHub 来源不一致",
        )?;
        let n = GitHubLocation::parse(parent_id)?;
        match n.kind {
            GitHubNodeKind::Account | GitHubNodeKind::Owner => {
                let mine = n.kind == GitHubNodeKind::Account
                    || credential
                        .map(|c| c.field("username").to_lowercase() == n.owner.to_lowercase())
                        .unwrap_or(false);
                require(!mine || credential.is_some(), "请先登录 GitHub")?;
                let endpoint;
                let mut query = vec![("sort".to_string(), "updated".to_string())];
                if mine {
                    endpoint = "/user/repos".to_string();
                    query.push((
                        "affiliation".to_string(),
                        "owner,collaborator,organization_member".to_string(),
                    ));
                } else {
                    let owner = self
                        .get_json(
                            &format!("/users/{}", Self::encode(&n.owner)),
                            credential,
                            &[],
                        )
                        .await?;
                    endpoint = format!(
                        "/{}/{}/repos",
                        if owner.str("type") == "Organization" {
                            "orgs"
                        } else {
                            "users"
                        },
                        Self::encode(&n.owner)
                    );
                }
                let repos = self.pages(&endpoint, credential, &query).await?;
                let mut files = Vec::new();
                for repo in repos {
                    let node = Self::repo_node(&repo, credential.is_some());
                    let mut info = Json::new();
                    info.insert("description".into(), json!(repo.str("description")));
                    info.insert("private".into(), json!(repo.boolean("private")));
                    files.push(Self::folder(
                        &node,
                        &repo.str("full_name"),
                        parent_id,
                        &repo.str("updated_at"),
                        info,
                    ));
                }
                Ok(files)
            }
            GitHubNodeKind::Repository => {
                let repo = self.repository(&n, credential).await?;
                let root = Self::repo_node(&repo, credential.is_some());
                let mut files = Vec::new();
                let mut code = root.clone();
                code.kind = GitHubNodeKind::Code;
                files.push(Self::folder(
                    &code,
                    &format!("代码 · {}", root.r#ref),
                    parent_id,
                    "",
                    Json::new(),
                ));
                let mut branches = root.clone();
                branches.kind = GitHubNodeKind::Branches;
                files.push(Self::folder(
                    &branches,
                    "分支",
                    parent_id,
                    "",
                    Json::new(),
                ));
                let mut releases = root.clone();
                releases.kind = GitHubNodeKind::Releases;
                files.push(Self::folder(
                    &releases,
                    "Releases · 发布附件",
                    parent_id,
                    "",
                    Json::new(),
                ));
                if repo.integer("size") > 0 {
                    files.push(Self::archive_file(&root, parent_id));
                }
                Ok(files)
            }
            GitHubNodeKind::Branches => {
                let mut files = Vec::new();
                for b in self
                    .pages(&format!("{}/branches", Self::base(&n)), credential, &[])
                    .await?
                {
                    let mut node = n.clone();
                    node.kind = GitHubNodeKind::Code;
                    node.r#ref = b.str("name");
                    node.path.clear();
                    node.branch = true;
                    files.push(Self::folder(
                        &node,
                        &node.r#ref.clone(),
                        parent_id,
                        "",
                        Json::new(),
                    ));
                }
                Ok(files)
            }
            GitHubNodeKind::Code => self.code_files(&n, credential).await,
            GitHubNodeKind::Releases => {
                let mut files = Vec::new();
                for r in self
                    .pages(&format!("{}/releases", Self::base(&n)), credential, &[])
                    .await?
                {
                    let mut node = n.clone();
                    node.kind = GitHubNodeKind::Release;
                    node.release_id = r.str("id");
                    node.r#ref = r.str("tag_name");
                    node.branch = false;
                    node.writable = n.writable && !r.boolean("immutable");
                    let name = format!(
                        "{}{}",
                        r.str("name").if_empty(r.str("tag_name")),
                        if r.boolean("draft") { " · 草稿" } else { "" }
                    );
                    files.push(Self::folder(
                        &node,
                        &name,
                        parent_id,
                        &r.str("published_at").if_empty(r.str("created_at")),
                        Json::new(),
                    ));
                }
                Ok(files)
            }
            GitHubNodeKind::Release => {
                let mut files = Vec::new();
                for a in self
                    .pages(
                        &format!("{}/releases/{}/assets", Self::base(&n), n.release_id),
                        credential,
                        &[],
                    )
                    .await?
                {
                    if a.str("state") == "uploaded" {
                        files.push(Self::asset_file(&n, &a, None));
                    }
                }
                files.push(Self::archive_file(&n, parent_id));
                Ok(files)
            }
            GitHubNodeKind::Asset => {
                let a = self
                    .get_json(
                        &format!("{}/releases/assets/{}", Self::base(&n), n.asset_id),
                        credential,
                        &[],
                    )
                    .await?;
                Ok(vec![Self::asset_file(&n, &a, Some(parent_id))])
            }
            GitHubNodeKind::Archive => Ok(vec![Self::archive_file(&n, parent_id)]),
            GitHubNodeKind::File => {
                let reference = if n.branch {
                    format!("refs/heads/{}", n.r#ref)
                } else {
                    n.r#ref.clone()
                };
                let info = self
                    .get_json(
                        &format!("{}/contents/{}", Self::base(&n), Self::encode_path(&n.path)),
                        credential,
                        &[("ref".to_string(), reference)],
                    )
                    .await?;
                require(
                    info.str("type") == "file" || info.str("type") == "symlink",
                    "GitHub 链接指向的不是文件",
                )?;
                let mut token = Json::new();
                token.insert("sha".into(), json!(info.str("sha")));
                token.insert(
                    "type".into(),
                    json!(if info.str("type") == "symlink" {
                        "symlink"
                    } else {
                        "blob"
                    }),
                );
                token.insert(
                    "mode".into(),
                    json!(if info.str("type") == "symlink" {
                        "120000"
                    } else {
                        "100644"
                    }),
                );
                Ok(vec![CloudFile::new(n.id(), info.str("name"))
                    .size(info.integer("size"))
                    .parent(parent_id)
                    .token(
                        serde_json::to_string(&Value::Object(token))
                            .unwrap_or_else(|_| "{}".to_string()),
                    )])
            }
        }
    }

    fn can_upload_to(&self, session: &BrowseSession, parent: &str) -> bool {
        let n = GitHubLocation::try_parse(parent);
        Self::manageable(session, n.as_ref())
            && n.map(|node| {
                (node.kind == GitHubNodeKind::Code && node.branch)
                    || node.kind == GitHubNodeKind::Release
            })
            .unwrap_or(false)
    }

    fn can_create_folder_in(&self, session: &BrowseSession, parent: &str) -> bool {
        let n = GitHubLocation::try_parse(parent);
        Self::manageable(session, n.as_ref())
            && n.map(|node| node.kind == GitHubNodeKind::Code && node.branch)
                .unwrap_or(false)
    }

    fn can_rename_file(&self, session: &BrowseSession, file: &CloudFile) -> bool {
        let n = GitHubLocation::try_parse(&file.id);
        Self::manageable(session, n.as_ref())
            && n.map(|node| node.is_code_item() || node.kind == GitHubNodeKind::Asset)
                .unwrap_or(false)
    }

    fn can_delete_file(&self, session: &BrowseSession, file: &CloudFile) -> bool {
        self.can_rename_file(session, file)
    }

    fn can_move_file(&self, session: &BrowseSession, file: &CloudFile) -> bool {
        let n = GitHubLocation::try_parse(&file.id);
        Self::manageable(session, n.as_ref())
            && n.map(|node| node.is_code_item()).unwrap_or(false)
    }

    fn can_download_file(&self, _session: &BrowseSession, file: &CloudFile) -> bool {
        GitHubLocation::try_parse(&file.id)
            .map(|n| {
                matches!(
                    n.kind,
                    GitHubNodeKind::Code
                        | GitHubNodeKind::Release
                        | GitHubNodeKind::File
                        | GitHubNodeKind::Asset
                        | GitHubNodeKind::Archive
                )
            })
            .unwrap_or(false)
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(
            !file.is_directory && self.can_download_file(session, file),
            "请选择代码文件或发布附件下载",
        )?;
        let n = GitHubLocation::parse(&file.id)?;
        let mut url;
        let mut download_headers = http_headers(&[("User-Agent", USER_AGENT)]);
        match n.kind {
            GitHubNodeKind::File => {
                let info = Self::info(file);
                require(
                    info.str("type") != "commit" && info.str("mode") != "120000",
                    "此项为子模块或符号链接，请下载仓库源码 ZIP",
                )?;
                let reference = if n.branch {
                    format!("refs/heads/{}", n.r#ref)
                } else {
                    n.r#ref.clone()
                };
                let info = self
                    .get_json(
                        &format!("{}/contents/{}", Self::base(&n), Self::encode_path(&n.path)),
                        credential,
                        &[("ref".to_string(), reference)],
                    )
                    .await?;
                require(
                    info.str("type") == "file",
                    "GitHub 源文件已变化，请刷新后重试",
                )?;
                let expected = Self::info(file).str("sha");
                require(
                    expected.is_empty() || info.str("sha") == expected,
                    "GitHub 文件内容已变化，请刷新文件列表后下载",
                )?;
                if info.str("encoding") == "base64" && info.integer("size") < 1024 {
                    let content_raw = info.str("content");
                    let compact = Regex::new(r"\s").unwrap().replace_all(&content_raw, "");
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact.as_ref()) {
                        let content = String::from_utf8_lossy(&bytes);
                        require(
                            !content.starts_with("version https://git-lfs.github.com/spec/v1"),
                            "此文件由 Git LFS 管理，请从 GitHub 网页下载，或选择 Releases 附件",
                        )?;
                    }
                }
                url = info.str("download_url");
                require(
                    Self::download_url(&url),
                    "GitHub 未返回有效的文件直链，请稍后重试",
                )?;
                let mut raw_ready = false;
                let probe_url = self
                    .acceleration
                    .as_ref()
                    .map(|factory| factory().url_for(&url, &download_headers))
                    .unwrap_or_else(|| url.clone());
                let probe_result = self
                    .http
                    .peek(&probe_url, &download_headers, 1, false)
                    .await;
                match probe_result {
                    Ok(probe) => {
                        let location = probe.header("location");
                        let redirect = if location.is_empty() {
                            None
                        } else {
                            url::Url::parse(&probe_url)
                                .ok()
                                .and_then(|base| base.join(&location).ok())
                        };
                        let redirect_ok = redirect
                            .as_ref()
                            .map(|r| {
                                matches!(r.scheme(), "http" | "https")
                                    && !r.host_str().unwrap_or("").is_empty()
                                    && r.username().is_empty()
                                    && r.password().is_none()
                            })
                            .unwrap_or(false);
                        raw_ready = probe.successful()
                            || (matches!(probe.status, 301 | 302 | 303 | 307 | 308)
                                && (Self::download_url(&location)
                                    || (probe_url != url && redirect.is_some() && redirect_ok)));
                    }
                    Err(error) => {
                        if matches!(
                            error.kind,
                            ErrorKind::HttpConnection | ErrorKind::HttpTimeout
                        ) {
                            self.http.checkpoint()?;
                        } else {
                            return Err(error);
                        }
                    }
                }
                if !raw_ready {
                    let fallback = format!(
                        "https://api.github.com{}/git/blobs/{}",
                        Self::base(&n),
                        Self::encode(&info.str("sha"))
                    );
                    let headers =
                        self.headers(None, Some("application/vnd.github.raw+json"))?;
                    let probe = self.http.peek(&fallback, &headers, 1, false).await?;
                    if probe.status == 404 {
                        return Err(AppError::new(
                            "GitHub 原始文件服务器暂时无法连接，请检查网络后重试",
                        ));
                    }
                    self.check(&probe)?;
                    url = fallback;
                    download_headers = headers;
                }
            }
            GitHubNodeKind::Asset => {
                let a = self
                    .get_json(
                        &format!("{}/releases/assets/{}", Self::base(&n), n.asset_id),
                        credential,
                        &[],
                    )
                    .await?;
                require(
                    a.str("state") == "uploaded" && a.integer("size") == file.size,
                    "GitHub 发布附件仍在上传或内容已变化",
                )?;
                let repo = self.repository(&n, credential).await?;
                url = if repo.boolean("private") {
                    self.redirect_download(
                        &format!("{}/releases/assets/{}", Self::base(&n), n.asset_id),
                        credential,
                        "application/octet-stream",
                    )
                    .await?
                } else {
                    a.str("browser_download_url")
                };
            }
            GitHubNodeKind::Archive => {
                let ref_path = if n.branch {
                    format!("refs/heads/{}", n.r#ref)
                } else {
                    n.r#ref.clone()
                };
                url = self
                    .redirect_download(
                        &format!(
                            "{}/zipball/{}",
                            Self::base(&n),
                            Self::encode_path(&ref_path)
                        ),
                        credential,
                        "application/vnd.github+json",
                    )
                    .await?;
            }
            _ => return Err(AppError::new("请选择代码文件或发布附件下载")),
        }
        let host_ok = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h == "api.github.com"))
            .unwrap_or(false);
        require(
            Self::download_url(&url) || host_ok,
            "GitHub 未返回有效的文件直链，请稍后重试",
        )?;
        let mut spec = DownloadSpec::new(url, file.name.clone());
        spec.expected_size = file.size;
        spec.headers = download_headers;
        spec.profile = Some("github".to_string());
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        Ok(spec)
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.upload_file(session, parent, source, credential, on_progress)
            .await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        self.create_folder_impl(session, parent, name, credential)
            .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.rename_impl(session, file, name, credential).await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.move_impl(session, files, target, credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        self.delete_impl(session, files, credential).await
    }

    async fn create_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _options: &ShareOptions,
        _credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Err(AppError::new("GitHub暂不支持创建分享"))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("GitHub暂不支持转存分享"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_id_round_trips() {
        let mut n = GitHubLocation::new(GitHubNodeKind::Code, "octocat");
        n.repo = "Hello-World".into();
        n.r#ref = "main".into();
        n.path = "src/lib.rs".into();
        n.writable = true;
        let id = n.id();
        assert_eq!(GitHubLocation::try_parse(&id), Some(n));
    }

    #[test]
    fn download_url_whitelist() {
        assert!(GitHubConnector::download_url(
            "https://raw.githubusercontent.com/o/r/main/a.txt"
        ));
        assert!(GitHubConnector::download_url(
            "https://objects.githubusercontent.com/abc"
        ));
        assert!(!GitHubConnector::download_url(
            "http://raw.githubusercontent.com/o/r/main/a.txt"
        ));
        assert!(!GitHubConnector::download_url(
            "https://github.com.evil.example/o/r"
        ));
        assert!(!GitHubConnector::download_url(
            "https://user@github.com/o/r"
        ));
    }

    #[test]
    fn encode_path_encodes_segments() {
        assert_eq!(
            GitHubConnector::encode_path("a b/c#d"),
            "a%20b/c%23d"
        );
    }

    #[test]
    fn release_tail_parsing_matches_dart() {
        let tail = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_release_tail(&tail(&["tag", "v1.0"])).unwrap(),
            (false, false, "v1.0".to_string())
        );
        assert_eq!(
            parse_release_tail(&tail(&["latest"])).unwrap(),
            (true, false, String::new())
        );
        assert_eq!(
            parse_release_tail(&tail(&["download", "v1.0", "a.zip"])).unwrap(),
            (false, true, "v1.0".to_string())
        );
        assert_eq!(
            parse_release_tail(&tail(&["latest", "download", "a.zip"])).unwrap(),
            // Dart computes `take(len - 2)` after `skip(1)`, so the unused
            // tag slot is "download" for the `latest/download/...` form.
            (true, true, "download".to_string())
        );
        assert_eq!(
            parse_release_tail(&tail(&["download", "a.zip"]))
                .unwrap_err()
                .message,
            "GitHub 附件链接缺少文件名"
        );
    }
}
