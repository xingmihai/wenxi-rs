//! GitHub write operations. Port of `lib/data/providers/github_write.dart`.

use std::collections::HashSet;
use std::sync::Arc;

use base64::Engine;
use futures::StreamExt;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::github::{GitHubLocation, GitHubNodeKind};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::{BrowseSession, CloudFile, CloudConnector, Credential};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgress, UploadProgressCallback,
};
use wenxi_http::{HttpUpload, RequestBody};

use crate::github::{
    GitHubConnector, GitHubSnapshot, ASSET_UPLOAD_LIMIT, CODE_UPLOAD_LIMIT,
};
use crate::helpers::{
    file_chunks, report_progress, upload_stream,
};

struct EditContext {
    node: GitHubLocation,
    head: GitHubSnapshot,
    entries: Vec<Json>,
}

impl GitHubConnector {
    fn repo_lock(&self, n: &GitHubLocation) -> Arc<tokio::sync::Mutex<()>> {
        let key = n.repository().to_lowercase();
        let mut map = self
            .writes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn ensure_write(
        &self,
        session: &BrowseSession,
        n: &GitHubLocation,
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            session.can_manage_files() && n.writable,
            "当前 GitHub 目录只读，请使用有写入权限的账号打开仓库",
        )?;
        let repo = self.repository(n, Some(credential)).await?;
        require(
            repo.obj("permissions").boolean("push")
                && !repo.boolean("archived")
                && !repo.boolean("disabled"),
            "当前账号没有仓库写入权限，或仓库已归档",
        )?;
        self.http.checkpoint()?;
        Ok(())
    }

    pub(crate) async fn upload_file(
        &self,
        session: &BrowseSession,
        parent: &str,
        file: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        require(
            self.can_upload_to(session, parent),
            "请进入可写分支的代码目录或某个 Release 后上传",
        )?;
        let n = GitHubLocation::parse(parent)?;
        GitHubLocation::check_name(&file.name)?;
        let code = n.kind == GitHubNodeKind::Code;
        let limit = if code {
            CODE_UPLOAD_LIMIT
        } else {
            ASSET_UPLOAD_LIMIT
        };
        require(
            file.size <= limit,
            if code {
                "代码文件不能超过 100 MiB，请进入 Releases 上传附件（单文件最多 2 GiB）"
            } else {
                "GitHub 发布附件不能超过 2 GiB"
            },
        )?;
        let lock = self.repo_lock(&n);
        let _guard = lock.lock().await;
        self.ensure_write(session, &n, credential).await?;
        report_progress(&on_progress, UploadPhase::Preparing, 0, file.size);
        if code {
            self.upload_code(&n, file, credential, &on_progress).await
        } else {
            self.upload_asset(&n, file, credential, &on_progress).await
        }
    }

    async fn upload_code(
        &self,
        n: &GitHubLocation,
        file: &UploadFile,
        credential: &Credential,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let path = if n.path.is_empty() {
            file.name.clone()
        } else {
            format!("{}/{}", n.path, file.name)
        };
        require(n.branch, "标签和历史提交只读，请选择分支上传")?;
        let head = self.snapshot(n, Some(credential)).await?;
        if let Some(head) = &head {
            let parent = self.entry_at(n, head, &n.path, Some(credential)).await?;
            require(
                parent
                    .map(|e| e.str("type") == "tree")
                    .unwrap_or(false),
                "上传目录已移动或删除，请刷新后重试",
            )?;
            require(
                self.entry_at(n, head, &path, Some(credential))
                    .await?
                    .is_none(),
                "目录中已有同名文件，上传不会覆盖已有内容",
            )?;
        } else {
            require(n.path.is_empty(), "仓库为空，请先在代码根目录上传")?;
        }
        self.put_new_file(n, &path, file, credential, progress)
            .await
    }

    async fn put_new_file(
        &self,
        n: &GitHubLocation,
        path: &str,
        file: &UploadFile,
        credential: &Credential,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let message = format!("上传 {path}");
        let prefix = format!(
            "{{\"message\":{},\"branch\":{},\"content\":\"",
            serde_json::to_string(&message).unwrap_or_else(|_| "\"\"".to_string()),
            serde_json::to_string(&n.r#ref).unwrap_or_else(|_| "\"\"".to_string()),
        );
        let suffix = "\"}";
        let encoded_len = ((file.size + 2) / 3) * 4;
        let prefix_len = prefix.len() as i64;
        let total_length = prefix_len + encoded_len + suffix.len() as i64;

        let open_file = file.clone();
        let prefix_bytes = prefix.clone().into_bytes();
        let suffix_bytes = suffix.as_bytes().to_vec();
        let open: wenxi_http::UploadOpen = Arc::new(move || {
            let file = open_file.clone();
            let prefix = prefix_bytes.clone();
            let suffix = suffix_bytes.clone();
            let chunks = file_chunks(&file, 0, file.size, 3 * 256 * 1024).map(|result| {
                result.map(|bytes| {
                    bytes::Bytes::from(
                        base64::engine::general_purpose::STANDARD.encode(&bytes),
                    )
                })
            });
            Box::pin(
                futures::stream::once(async move { Ok(bytes::Bytes::from(prefix)) })
                    .chain(chunks)
                    .chain(futures::stream::once(async move {
                        Ok(bytes::Bytes::from(suffix))
                    })),
            )
        });

        let size = file.size;
        let progress_for_http = progress.clone();
        let on_http_progress: wenxi_http::UploadProgress =
            Arc::new(move |sent: i64, _total: i64| {
                if let Some(cb) = &progress_for_http {
                    let encoded = (sent - prefix_len).clamp(0, encoded_len);
                    let bytes = (encoded.saturating_mul(3) / 4).clamp(0, size.max(0));
                    cb(UploadProgress::new(UploadPhase::Uploading, bytes, size));
                }
            });
        let upload = HttpUpload {
            open,
            length: total_length,
            fields: None,
            file_name: String::new(),
            field_name: String::new(),
            on_progress: Some(on_http_progress),
            binary_response: false,
        };
        let response = self
            .request(
                "PUT",
                &format!(
                    "{}/contents/{}",
                    Self::base(n),
                    Self::encode_path(path)
                ),
                Some(credential),
                &[],
                Some(RequestBody::Upload(upload)),
                &[],
            )
            .await?;
        require(
            response.status == 201,
            "GitHub 未确认新文件创建，请刷新目录核对",
        )?;
        let content = response.json()?.obj("content");
        require(
            !content.str("sha").is_empty() && content.str("path") == path,
            "GitHub 上传已提交，但返回信息不完整，请刷新文件列表",
        )?;
        report_progress(progress, UploadPhase::Finishing, file.size, file.size);
        let mut node = n.clone();
        node.kind = GitHubNodeKind::File;
        node.path = path.to_string();
        let mut token = Json::new();
        token.insert("sha".into(), json!(content.str("sha")));
        token.insert("type".into(), json!("blob"));
        token.insert("mode".into(), json!("100644"));
        Ok(CloudFile::new(node.id(), file.name.clone())
            .parent(n.id())
            .size(file.size)
            .token(
                serde_json::to_string(&Value::Object(token))
                    .unwrap_or_else(|_| "{}".to_string()),
            ))
    }

    async fn writable_release(
        &self,
        n: &GitHubLocation,
        credential: &Credential,
    ) -> AppResult<Json> {
        require(!n.release_id.is_empty(), "请先打开一个已创建的 Release")?;
        let release = self
            .get_json(
                &format!("{}/releases/{}", Self::base(n), n.release_id),
                Some(credential),
                &[],
            )
            .await?;
        require(
            !release.boolean("immutable"),
            "此 Release 已锁定，不能修改发布附件",
        )?;
        Ok(release)
    }

    async fn upload_asset(
        &self,
        n: &GitHubLocation,
        file: &UploadFile,
        credential: &Credential,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let release = self.writable_release(n, credential).await?;
        let files = self
            .pages(
                &format!("{}/releases/{}/assets", Self::base(n), n.release_id),
                Some(credential),
                &[],
            )
            .await?;
        require(
            !files.iter().any(|f| f.str("name") == file.name),
            "此发布中已有同名附件，请改名后上传",
        )?;
        let template = release.str("upload_url");
        let base_template = template.split('{').next().unwrap_or("");
        let mut uri = url::Url::parse(base_template)
            .map_err(|_| AppError::new("GitHub 返回的附件上传地址无效"))?;
        let expected_path = format!(
            "{}/releases/{}/assets",
            Self::base(n),
            n.release_id
        )
        .to_lowercase();
        let valid = uri.scheme() == "https"
            && uri.host_str() == Some("uploads.github.com")
            && uri.port_or_known_default() == Some(443)
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.path().to_lowercase() == expected_path;
        require(valid, "GitHub 返回的附件上传地址无效")?;
        uri.set_query(None);
        uri.query_pairs_mut().append_pair("name", &file.name);

        let size = file.size;
        let progress_for_http = progress.clone();
        let on_http_progress: wenxi_http::UploadProgress =
            Arc::new(move |sent: i64, _total: i64| {
                if let Some(cb) = &progress_for_http {
                    let bound = size.max(0);
                    cb(UploadProgress::new(
                        UploadPhase::Uploading,
                        sent.clamp(0, bound),
                        size,
                    ));
                }
            });
        let upload = HttpUpload {
            open: upload_stream(file.clone(), 0, file.size, 256 * 1024),
            length: file.size,
            fields: None,
            file_name: String::new(),
            field_name: String::new(),
            on_progress: Some(on_http_progress),
            binary_response: false,
        };
        let headers = self.headers(Some(credential), None)?;
        let content_type = if file.mime_type.is_empty() {
            "application/octet-stream"
        } else {
            file.mime_type.as_str()
        };
        let response = self
            .http
            .request(
                "POST",
                uri.as_str(),
                Some(RequestBody::Upload(upload)),
                &headers,
                false,
                Some(content_type),
            )
            .await?;
        self.check(&response)?;
        let data = response.json()?;
        require(
            !data.str("id").is_empty()
                && data.str("state") == "uploaded"
                && data.integer("size") == file.size,
            "GitHub 附件上传未完成，请刷新后检查",
        )?;
        report_progress(progress, UploadPhase::Finishing, file.size, file.size);
        Ok(Self::asset_file(n, &data, None))
    }

    pub(crate) async fn create_folder_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        require(
            self.can_create_folder_in(session, parent),
            "请进入可写的代码目录后创建文件夹",
        )?;
        GitHubLocation::check_name(name)?;
        let n = GitHubLocation::parse(parent)?;
        let path = if n.path.is_empty() {
            name.to_string()
        } else {
            format!("{}/{}", n.path, name)
        };
        let lock = self.repo_lock(&n);
        let _guard = lock.lock().await;
        self.ensure_write(session, &n, credential).await?;
        let head = self.snapshot(&n, Some(credential)).await?;
        if let Some(head) = &head {
            require(
                self.entry_at(&n, head, &path, Some(credential))
                    .await?
                    .is_none(),
                "目录中已有同名项目，请换一个名称",
            )?;
            let entry = self.entry_at(&n, head, &n.path, Some(credential)).await?;
            require(
                entry
                    .map(|e| e.str("type") == "tree")
                    .unwrap_or(false),
                "父目录已变化，请刷新后重试",
            )?;
        } else {
            require(
                n.path.is_empty(),
                "仓库为空，请在代码根目录创建文件夹",
            )?;
        }
        let gitkeep = UploadFile::from_bytes(".gitkeep", Vec::new())?;
        self.put_new_file(
            &n,
            &format!("{path}/.gitkeep"),
            &gitkeep,
            credential,
            &None,
        )
        .await?;
        let fresh = self.snapshot(&n, Some(credential)).await?;
        let created = match fresh {
            Some(fresh) => self.entry_at(&n, &fresh, &path, Some(credential)).await?,
            None => None,
        };
        let created = created.ok_or_else(|| AppError::new("文件夹已提交，请刷新查看"))?;
        let mut node = n.clone();
        node.kind = GitHubNodeKind::Code;
        node.path = path;
        let mut info = Json::new();
        info.insert("sha".into(), json!(created.str("sha")));
        info.insert("type".into(), json!("tree"));
        info.insert("mode".into(), json!("040000"));
        Ok(Self::folder(&node, name, parent, "", info))
    }

    async fn edit_context(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<EditContext> {
        require(!files.is_empty(), "请先选择文件")?;
        let n = GitHubLocation::parse(&files[0].id)?;
        require(
            n.is_code_item(),
            "只能修改分支中的代码文件或文件夹",
        )?;
        self.ensure_write(session, &n, credential).await?;
        let head = self
            .snapshot(&n, Some(credential))
            .await?
            .ok_or_else(|| AppError::new("GitHub 分支不存在或为空，请刷新"))?;
        let mut paths: HashSet<String> = HashSet::new();
        let mut entries: Vec<Json> = Vec::new();
        for file in files {
            let target = GitHubLocation::parse(&file.id)?;
            require(
                target.repository() == n.repository()
                    && target.r#ref == n.r#ref
                    && target.is_code_item(),
                "一次操作只能修改同一仓库、同一分支的文件",
            )?;
            require(paths.insert(target.path.clone()), "不能重复选择同一文件")?;
            let current = self
                .entry_at(&n, &head, &target.path, Some(credential))
                .await?;
            let expected = Self::info(file).str("sha");
            let matches = current
                .as_ref()
                .map(|c| !expected.is_empty() && c.str("sha") == expected)
                .unwrap_or(false);
            require(
                matches,
                "文件内容已变化或已被移动，请刷新后重新选择，原文件未修改",
            )?;
            let mut entry = current.unwrap();
            entry.insert("path".into(), json!(target.path));
            entries.push(entry);
        }
        let nested = paths.iter().any(|path| {
            paths
                .iter()
                .any(|other| other != path && path.starts_with(&format!("{other}/")))
        });
        require(!nested, "请勿同时选择文件夹和它的子文件")?;
        Ok(EditContext {
            node: n,
            head,
            entries,
        })
    }

    async fn commit_tree(
        &self,
        n: &GitHubLocation,
        head: &GitHubSnapshot,
        changes: Vec<Json>,
        message: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let tree_body = json!({
            "base_tree": head.tree,
            "tree": changes,
        });
        let response = self
            .request(
                "POST",
                &format!("{}/git/trees", Self::base(n)),
                Some(credential),
                &[],
                Some(RequestBody::Text(tree_body.to_string())),
                &[],
            )
            .await?;
        let tree = response.json()?.str("sha");
        require(!tree.is_empty(), "GitHub 未生成新的目录记录")?;
        let commit_body = json!({
            "message": message,
            "tree": tree,
            "parents": [head.commit],
        });
        let response = self
            .request(
                "POST",
                &format!("{}/git/commits", Self::base(n)),
                Some(credential),
                &[],
                Some(RequestBody::Text(commit_body.to_string())),
                &[],
            )
            .await?;
        let commit = response.json()?.str("sha");
        require(!commit.is_empty(), "GitHub 未生成新的提交记录")?;
        let patch_body = json!({
            "sha": commit,
            "force": false,
        });
        let result = self
            .request(
                "PATCH",
                &format!(
                    "{}/git/refs/heads/{}",
                    Self::base(n),
                    Self::encode_path(&n.r#ref)
                ),
                Some(credential),
                &[],
                Some(RequestBody::Text(patch_body.to_string())),
                &[],
            )
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(error)
                if matches!(
                    error.kind,
                    ErrorKind::HttpConnection | ErrorKind::HttpTimeout | ErrorKind::HttpStatus
                ) =>
            {
                // A lost response is not proof that the commit failed. Confirm
                // before reporting failure; never retry a force update or
                // overwrite a new head.
                match self.snapshot(n, Some(credential)).await {
                    Ok(Some(current)) if current.commit == commit => Ok(()),
                    _ => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    fn tree_change(entry: &Json, path: &str, remove: bool) -> Json {
        let mut map = Json::new();
        map.insert("path".into(), json!(path));
        map.insert("mode".into(), json!(entry.str("mode")));
        map.insert("type".into(), json!(entry.str("type")));
        map.insert(
            "sha".into(),
            if remove {
                Value::Null
            } else {
                json!(entry.str("sha"))
            },
        );
        map
    }

    pub(crate) async fn rename_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            self.can_rename_file(session, file),
            "此项目不能重命名，请选择代码文件或发布附件",
        )?;
        GitHubLocation::check_name(name)?;
        if file.name == name {
            return Ok(());
        }
        let n = GitHubLocation::parse(&file.id)?;
        let lock = self.repo_lock(&n);
        let _guard = lock.lock().await;
        if n.kind == GitHubNodeKind::Asset {
            self.ensure_write(session, &n, credential).await?;
            self.writable_release(&n, credential).await?;
            let assets = self
                .checked_assets(&n, std::slice::from_ref(file), credential)
                .await?;
            require(
                !assets
                    .iter()
                    .any(|a| a.str("name") == name && a.str("id") != n.asset_id),
                "此发布中已有同名附件，请换一个名称",
            )?;
            let body = json!({ "name": name });
            self.request(
                "PATCH",
                &format!(
                    "{}/releases/assets/{}",
                    Self::base(&n),
                    n.asset_id
                ),
                Some(credential),
                &[],
                Some(RequestBody::Text(body.to_string())),
                &[],
            )
            .await?;
            return Ok(());
        }
        let edit = self
            .edit_context(session, std::slice::from_ref(file), credential)
            .await?;
        let mut parts: Vec<&str> = n.path.split('/').collect();
        parts.pop();
        parts.push(name);
        let target = parts.join("/");
        require(
            self.entry_at(&edit.node, &edit.head, &target, Some(credential))
                .await?
                .is_none(),
            "已有同名文件或文件夹，请换一个名称",
        )?;
        let entry = edit.entries[0].clone();
        let changes = vec![
            Self::tree_change(&entry, &n.path, true),
            Self::tree_change(&entry, &target, false),
        ];
        self.commit_tree(
            &n,
            &edit.head,
            changes,
            &format!("重命名 {} 为 {target}", n.path),
            credential,
        )
        .await
    }

    async fn checked_assets(
        &self,
        n: &GitHubLocation,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<Vec<Json>> {
        let assets = self
            .pages(
                &format!("{}/releases/{}/assets", Self::base(n), n.release_id),
                Some(credential),
                &[],
            )
            .await?;
        for file in files {
            let target = GitHubLocation::parse(&file.id)?;
            require(
                target.kind == GitHubNodeKind::Asset
                    && target.repository() == n.repository()
                    && target.release_id == n.release_id,
                "请在同一个 Release 中选择附件",
            )?;
            let current = assets.iter().find(|a| a.str("id") == target.asset_id);
            let matches = current
                .map(|a| a.str("name") == file.name && a.integer("size") == file.size)
                .unwrap_or(false);
            require(matches, "发布附件已变化，请刷新后重试")?;
        }
        Ok(assets)
    }

    pub(crate) async fn delete_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            !files.is_empty() && files.iter().all(|f| self.can_delete_file(session, f)),
            "请选择可删除的代码文件或发布附件",
        )?;
        let n = GitHubLocation::parse(&files[0].id)?;
        let lock = self.repo_lock(&n);
        let _guard = lock.lock().await;
        if n.kind == GitHubNodeKind::Asset {
            self.ensure_write(session, &n, credential).await?;
            self.writable_release(&n, credential).await?;
            self.checked_assets(&n, files, credential).await?;
            let mut removed = 0;
            for file in files {
                let target = GitHubLocation::parse(&file.id)?;
                let result = self
                    .request(
                        "DELETE",
                        &format!(
                            "{}/releases/assets/{}",
                            Self::base(&n),
                            target.asset_id
                        ),
                        Some(credential),
                        &[],
                        None,
                        &[],
                    )
                    .await;
                match result {
                    Ok(_) => removed += 1,
                    Err(error) => {
                        if removed > 0 {
                            return Err(AppError::new(format!(
                                "已删除 {removed} 个附件，其余未完成，请刷新后重试"
                            )));
                        }
                        return Err(error);
                    }
                }
            }
            return Ok(());
        }
        let edit = self.edit_context(session, files, credential).await?;
        let changes: Vec<Json> = edit
            .entries
            .iter()
            .map(|entry| Self::tree_change(entry, &entry.str("path"), true))
            .collect();
        self.commit_tree(
            &n,
            &edit.head,
            changes,
            &format!("删除 {} 个文件或文件夹", files.len()),
            credential,
        )
        .await
    }

    pub(crate) async fn move_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            !files.is_empty() && files.iter().all(|f| self.can_move_file(session, f)),
            "请选择可移动的代码文件",
        )?;
        let to = GitHubLocation::parse(target)?;
        let n = GitHubLocation::parse(&files[0].id)?;
        require(
            to.kind == GitHubNodeKind::Code
                && to.repository() == n.repository()
                && to.r#ref == n.r#ref
                && to.branch,
            "GitHub 文件只能移动到同一仓库、同一分支的代码目录",
        )?;
        let lock = self.repo_lock(&n);
        let _guard = lock.lock().await;
        let edit = self.edit_context(session, files, credential).await?;
        let folder = self
            .entry_at(&edit.node, &edit.head, &to.path, Some(credential))
            .await?;
        require(
            folder
                .map(|e| e.str("type") == "tree")
                .unwrap_or(false),
            "目标文件夹已不存在，请重新选择",
        )?;
        let mut changes: Vec<Json> = Vec::new();
        let mut destinations: HashSet<String> = HashSet::new();
        for (index, file) in files.iter().enumerate() {
            let entry = &edit.entries[index];
            let source = entry.str("path");
            let destination = if to.path.is_empty() {
                file.name.clone()
            } else {
                format!("{}/{}", to.path, file.name)
            };
            require(
                destination != source && !destination.starts_with(&format!("{source}/")),
                "不能移动到原目录或自身的子目录",
            )?;
            let free = destinations.insert(destination.clone())
                && self
                    .entry_at(&edit.node, &edit.head, &destination, Some(credential))
                    .await?
                    .is_none();
            require(free, "目标目录存在同名项目，请先改名")?;
            changes.push(Self::tree_change(entry, &source, true));
            changes.push(Self::tree_change(entry, &destination, false));
        }
        self.commit_tree(
            &n,
            &edit.head,
            changes,
            &format!("移动 {} 个文件或文件夹", files.len()),
            credential,
        )
        .await
    }
}

#[allow(dead_code)]
fn _stream_marker() -> impl futures::Stream<Item = AppResult<bytes::Bytes>> {
    futures::stream::empty()
}
