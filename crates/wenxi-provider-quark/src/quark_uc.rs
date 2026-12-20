//! Port of `QuarkUcConnector` (`lib/data/providers/quark_uc.dart`) and the
//! shared protocol helpers from `uploads/quark_upload.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use base64::Engine;

use regex::Regex;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{objects, Json, JsonExt};
use wenxi_core::models::{
    new_id, BrowseMode, BrowseSession, CloudFile, CloudPlatform, Credential, DownloadCleanup,
    DownloadSpec, ShareCreation, ShareOptions,
};
use wenxi_http::HttpResult;

use crate::cloud::{provider_error, ProtocolOps, Session, StreamResolver};
use crate::util::{interpolate, json_text, unescape_display_name};

fn md5_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^0-9a-f])([0-9a-f]{32})(?:[^0-9a-f]|$)").unwrap()
    })
}

fn base64_md5_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/]{22}={0,2}$").unwrap())
}

/// `QuarkUcConnector._md5`.
pub(crate) fn md5_digest(value: Option<&Value>) -> String {
    let raw = json_text(value);
    let raw = raw.trim();
    if raw.is_empty()
        || matches!(
            raw.to_lowercase().as_str(),
            "0" | "null" | "none" | "undefined"
        )
    {
        return String::new();
    }
    if let Some(caps) = md5_regex().captures(raw) {
        if let Some(m) = caps.get(1) {
            return m.as_str().to_lowercase();
        }
    }
    if base64_md5_regex().is_match(raw) {
        let mut candidate = raw.to_string();
        while candidate.len() % 4 != 0 {
            candidate.push('=');
        }
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(candidate) {
            if bytes.len() == 16 {
                return hex::encode(bytes);
            }
        }
    }
    String::new()
}

/// `QuarkUcConnector._noMd5`.
pub(crate) fn no_md5(value: Option<&Value>) -> bool {
    let raw = json_text(value);
    let raw = raw.trim().to_lowercase();
    raw.is_empty()
        || matches!(
            raw.as_str(),
            "0" | "null" | "none" | "undefined" | "-" | "n/a" | "na"
        )
}

/// `QuarkUcConnector.success` (the non-CookieCloud variant).
#[allow(dead_code)]
pub(crate) fn base_success(platform: CloudPlatform, result: &HttpResult) -> AppResult<Json> {
    let j = result.json()?;
    let code = j.integer("code");
    let status = j.integer_or("status", if code == 0 { 200 } else { -1 });
    if !result.successful() || status != 200 {
        return Err(provider_error(
            platform,
            &j.str("message"),
            format!("{}请求失败（HTTP {}）", platform.short_name(), result.status),
            Some(code),
        ));
    }
    let data = j.get("data").cloned().unwrap_or(Value::Null);
    match data {
        Value::Object(_) => Ok(j.obj("data")),
        other => {
            let mut out = Json::new();
            out.insert("data".to_string(), other);
            Ok(out)
        }
    }
}

/// `QuarkUcConnector.list`.
pub(crate) async fn list_with<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    parent_id: &str,
    credential: Option<&Credential>,
) -> AppResult<Vec<CloudFile>> {
    let shared = conn.shared();
    let quark = conn.quark();
    let short = shared.short();
    let cookie = credential
        .map(|c| c.primary())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| session.meta("cookie"));
    let share = session.mode == BrowseMode::Share;
    let page_size: i64 = if quark { 100 } else { 50 };
    let mut result: Vec<CloudFile> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for page in 1..=100i64 {
        let path = if share {
            if quark {
                "share/sharepage/detail"
            } else {
                "transfer_share/detail"
            }
        } else {
            "file/sort"
        };
        let mut extra: Vec<(&str, String)> = Vec::new();
        if share {
            extra.push(("pwd_id", session.meta("shareId")));
            extra.push(("stoken", session.meta("stoken")));
        }
        extra.push(("pdir_fid", parent_id.to_string()));
        if share && quark {
            extra.push(("ver", "2".to_string()));
        }
        if share && !quark {
            extra.push(("entry", "ft".to_string()));
            extra.push(("fetch_file_list", "1".to_string()));
            extra.push(("passcode", String::new()));
            extra.push(("_fetch_task", "1".to_string()));
            extra.push(("_fetch_share", "1".to_string()));
        }
        extra.push(("_page", page.to_string()));
        extra.push(("_size", page_size.to_string()));
        extra.push(("_fetch_total", "1".to_string()));
        let sort = if share {
            if quark {
                "file_type:asc,file_name:asc"
            } else {
                ""
            }
        } else {
            "file_type:asc,updated_at:desc"
        };
        extra.push(("_sort", sort.to_string()));
        let url = ctx.url(path, &extra);
        let headers = ctx.headers(&cookie, share && !quark);
        let response = ctx.get_request(&url, &headers).await?;
        let data = ctx.success(&response)?;
        let raw_batch: Value = match data.get("list") {
            Some(value) if !value.is_null() => value.clone(),
            _ => data
                .obj("detail_info")
                .get("list")
                .cloned()
                .unwrap_or(Value::Null),
        };
        let batch: Vec<Json> = match &raw_batch {
            Value::Array(_) => objects(&raw_batch),
            _ => {
                return Err(AppError::new(format!(
                    "{}文件列表响应不完整，请刷新重试",
                    short
                )))
            }
        };
        let mut added = 0usize;
        for j in &batch {
            let fid = j.str("fid");
            require(!fid.is_empty(), format!("{}文件标识缺失，请刷新列表", short))?;
            if !seen.insert(fid.clone()) {
                continue;
            }
            added += 1;
            let checksum = if quark {
                String::new()
            } else {
                md5_digest(j.get("md5"))
            };
            let raw_name = j.str("file_name");
            let name = if raw_name.is_empty() {
                j.str("fname")
            } else {
                raw_name
            };
            let display_name = if quark {
                unescape_display_name(&name)
            } else {
                name.clone()
            };
            let size = j.integer_or("size", j.integer("fsize"));
            let is_directory = j.boolean_or(
                "dir",
                j.integer("dir") == 1 || j.integer("isdir") == 1,
            );
            let file_parent = if share {
                parent_id.to_string()
            } else {
                let raw = j.str("pdir_fid");
                if raw.is_empty() {
                    parent_id.to_string()
                } else {
                    raw
                }
            };
            let token = j.str(if share { "share_fid_token" } else { "fid_token" });
            let updated = j.str("updated_at");
            let modified_at = if updated.is_empty() {
                j.str("modify_time")
            } else {
                updated
            };
            let thumbnail_url = j.str("thumbnail");
            let (hash_type, hash_value) = if checksum.is_empty() {
                (None, None)
            } else {
                (Some("md5".to_string()), Some(checksum))
            };
            result.push(CloudFile {
                id: fid,
                name,
                display_name,
                size,
                is_directory,
                parent_id: file_parent,
                token,
                modified_at,
                hash_type,
                hash_value,
                thumbnail_url,
            });
        }
        if batch.len() < page_size as usize || added == 0 {
            break;
        }
        require(page < 100, "目录文件过多，请缩小范围后重试")?;
    }
    Ok(result)
}

/// `QuarkUcConnector.resolveFile` (file/download).
pub(crate) async fn resolve_file_default<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    fid: &str,
    _name: &str,
    cookie: &str,
    _for_playback: bool,
) -> AppResult<Json> {
    let ve = if conn.quark() { "3.23.2" } else { "1.6.1" };
    ctx.post(
        "file/download",
        &json!({ "fids": [fid] }),
        cookie,
        &[("sys", "win32".to_string()), ("ve", ve.to_string())],
    )
    .await
}

/// `QuarkUcConnector._folder`.
pub(crate) async fn folder_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    parent: &str,
    name: &str,
    cookie: &str,
) -> AppResult<String> {
    let data = ctx
        .post(
            "file",
            &json!({
                "pdir_fid": parent,
                "file_name": name,
                "dir_path": "",
                "dir_init_lock": false,
            }),
            cookie,
            &[],
        )
        .await?;
    let fid = data.str("fid");
    require(
        !fid.is_empty(),
        format!("{}创建目录失败", conn.shared().short()),
    )?;
    Ok(fid)
}

/// `QuarkUcConnector._poll`.
pub(crate) async fn poll<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    task_id: &str,
    cookie: &str,
) -> AppResult<Json> {
    let shared = conn.shared();
    let short = shared.short();
    for attempt in 0..20 {
        let _ = attempt;
        let url = ctx.url(
            "task",
            &[
                ("task_id", task_id.to_string()),
                ("retry_index", "0".to_string()),
            ],
        );
        let headers = ctx.headers(cookie, false);
        let response = ctx.get_request(&url, &headers).await?;
        let data = ctx.success(&response)?;
        let status = data.integer("status");
        let task_status = data.integer("task_status");
        if matches!(status, 3 | 4) || matches!(task_status, 3 | 4) {
            return Err(provider_error(
                shared.platform,
                &data.str("message"),
                format!("{}异步任务失败", short),
                Some(data.integer("code")),
            ));
        }
        if data.integer("finished_at") > 0 || status == 2 || task_status == 2 {
            return Ok(data);
        }
        tokio::time::sleep(shared.task_delay).await;
    }
    Err(AppError::new(format!("{}异步任务超时", short)))
}

/// `QuarkUcConnector._finishMutation`.
pub(crate) async fn finish_mutation<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    result: &Json,
    cookie: &str,
) -> AppResult<()> {
    let task = result.str("task_id");
    if !task.is_empty() && !result.boolean("finish") {
        poll(conn, ctx, &task, cookie).await?;
    }
    Ok(())
}

/// `QuarkUcConnector._awaitVisible`.
pub(crate) async fn await_visible<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    parent: &str,
    credential: &Credential,
    visible: &(dyn Fn(&[CloudFile]) -> bool + Send + Sync),
) -> AppResult<()> {
    let shared = conn.shared();
    for attempt in 0..8 {
        ctx.checkpoint().await?;
        let items = list_with(conn, ctx, session, parent, Some(credential)).await?;
        if visible(&items) {
            return Ok(());
        }
        if attempt < 7 {
            tokio::time::sleep(shared.task_delay).await;
        }
    }
    Err(AppError::new(format!(
        "{} 已受理操作，列表尚未更新，请稍后刷新确认",
        shared.short()
    )))
}

fn personal(session: &BrowseSession) -> AppResult<()> {
    require(session.mode == BrowseMode::Personal, "请在个人网盘中执行此操作")
}

/// `QuarkUcConnector.prepareFile`.
pub(crate) async fn prepare_file_inner<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    file: &CloudFile,
    credential: Option<&Credential>,
    for_playback: bool,
    resolve_stream: Option<StreamResolver>,
) -> AppResult<DownloadSpec> {
    let shared = conn.shared();
    let quark = conn.quark();
    let short = shared.short();
    require(!file.is_directory, "文件夹不能直接下载")?;
    let cookie = credential
        .map(|c| c.primary())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| session.meta("cookie"));
    let mut cleanup: Option<DownloadCleanup> = None;
    let result: AppResult<DownloadSpec> = async {
        let mut fid = file.id.clone();
        if session.mode == BrowseMode::Share {
            let cred = credential.ok_or_else(|| {
                AppError::new(format!("{}分享下载需要登录账号", short))
            })?;
            let mut root_meta = HashMap::new();
            root_meta.insert("cookie".to_string(), cookie.clone());
            let root = BrowseSession {
                platform: shared.platform,
                mode: BrowseMode::Personal,
                title: String::new(),
                root_id: "0".to_string(),
                metadata: root_meta,
                source_link: None,
            };
            let base_id = {
                let _guard = shared.temp_root_gate.lock().await;
                ctx.checkpoint().await?;
                let items = list_with(conn, ctx, &root, "0", Some(cred)).await?;
                let existing = items
                    .into_iter()
                    .find(|f| f.is_directory && f.name == "文析助手临时转存");
                match existing {
                    Some(directory) => directory.id,
                    None => folder_op(conn, ctx, "0", "文析助手临时转存", &cookie).await?,
                }
            };
            ctx.checkpoint().await?;
            let stamp = chrono::Utc::now().timestamp_millis();
            let suffix: String = new_id().chars().take(8).collect();
            let directory = folder_op(
                conn,
                ctx,
                &base_id,
                &format!("tr_{}_{}", stamp, suffix),
                &cookie,
            )
            .await?;
            let cleanup_body = json!({
                "action_type": 2,
                "filelist": [directory],
                "exclude_fids": [],
            });
            let cleanup_spec = DownloadCleanup {
                url: ctx.url("file/delete", &[("uc_param_str", String::new())]),
                method: "POST".to_string(),
                body: Some(serde_json::to_string(&cleanup_body)?),
                action: None,
                headers: ctx.headers(&cookie, false),
            };
            if let Some(stage) = &shared.stage_cleanup {
                stage(cleanup_spec.clone()).await;
            }
            cleanup = Some(cleanup_spec);
            let ids = conn
                .save_shared_files(ctx, session, std::slice::from_ref(file), &directory, &cookie)
                .await?;
            require(
                !ids.is_empty(),
                format!("{}转存完成但未返回新文件 ID", short),
            )?;
            require(
                !(for_playback || resolve_stream.is_some()) || ids.len() == 1,
                format!("{}单文件转存结果不明确，请重新打开分享列表", short),
            )?;
            fid = ids[0].clone();
        }
        ctx.checkpoint().await?;
        if let Some(resolve) = resolve_stream {
            let mut stream = resolve(ctx, fid).await?;
            if let Some(pending) = &cleanup {
                stream.cleanup = Some(pending.clone());
            }
            return Ok(stream);
        }
        let data = conn
            .resolve_file(ctx, &fid, &file.name, &cookie, for_playback)
            .await?;
        let items: Vec<Json> = match data.get("data") {
            Some(Value::Array(_)) => data.list("data"),
            Some(Value::Object(_)) => vec![data.obj("data")],
            _ => vec![data.clone()],
        };
        let matches: Vec<&Json> = items.iter().filter(|item| item.str("fid") == fid).collect();
        let valid = matches.len() == 1
            || (matches.is_empty() && items.len() == 1 && items[0].str("fid").is_empty());
        require(
            valid,
            format!(
                "{} 返回的下载文件与所选文件不一致，请刷新列表后重试",
                short
            ),
        )?;
        let item = if matches.is_empty() {
            items[0].clone()
        } else {
            matches[0].clone()
        };
        let raw_direct = item.str("download_url");
        let direct = if raw_direct.is_empty() {
            item.str("url")
        } else {
            raw_direct
        };
        require(
            !direct.is_empty(),
            format!("{}没有返回可用下载链接", short),
        )?;
        let raw_md5 = item.get("md5");
        let checksum = if quark {
            String::new()
        } else {
            md5_digest(raw_md5)
        };
        require(
            quark || no_md5(raw_md5) || !checksum.is_empty(),
            format!("{} 返回的文件校验值无效，请重试", short),
        )?;
        let file_hash_type = file.hash_type.as_deref().map(|v| v.to_lowercase());
        let file_hash_value = file.hash_value.as_deref().unwrap_or("");
        let consistent = file_hash_type != Some("md5".to_string())
            || file_hash_value.is_empty()
            || checksum.is_empty()
            || file_hash_value.to_lowercase() == checksum;
        require(
            consistent,
            format!(
                "{} 返回的文件校验值与所选文件不一致，请刷新列表后重试",
                short
            ),
        )?;
        let raw_item_name = item.str("file_name");
        let item_name = if raw_item_name.is_empty() {
            file.name.clone()
        } else {
            raw_item_name
        };
        let file_name = if quark {
            unescape_display_name(&item_name)
        } else {
            item_name
        };
        let expected_size = item.integer_or("size", file.size);
        let (checksum_type, checksum_value) = if checksum.is_empty() {
            (file.hash_type.clone(), file.hash_value.clone())
        } else {
            (Some("md5".to_string()), Some(checksum))
        };
        Ok(DownloadSpec {
            url: direct,
            file_name,
            headers: ctx.headers(&cookie, false),
            expected_size,
            checksum_type,
            checksum_value,
            cleanup: cleanup.clone(),
            ..Default::default()
        })
    }
    .await;
    match result {
        Ok(spec) => Ok(spec),
        Err(error) => {
            if let Some(pending) = cleanup {
                let cleanup_result: AppResult<Json> = async {
                    let body = pending.body.clone().unwrap_or_else(|| "null".to_string());
                    let response = ctx
                        .post_json_raw_request(&pending.url, &body, &pending.headers)
                        .await?;
                    ctx.success(&response)
                }
                .await;
                let _ = cleanup_result;
            }
            Err(error)
        }
    }
}

/// `QuarkUcConnector.saveSharedFiles` (web route).
pub(crate) async fn save_shared_files_default<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    files: &[CloudFile],
    target: &str,
    cookie: &str,
) -> AppResult<Vec<String>> {
    let shared = conn.shared();
    let short = shared.short();
    require(!files.is_empty(), "请选择要转存的文件")?;
    require(
        !session.meta("shareId").is_empty()
            && !session.meta("stoken").is_empty()
            && files
                .iter()
                .all(|file| !file.id.is_empty() && !file.token.is_empty()),
        format!("{}分享凭证缺失，请重新打开分享列表", short),
    )?;
    let pdir_fid = files
        .first()
        .map(|file| file.parent_id.clone())
        .unwrap_or_default();
    let body = json!({
        "pwd_id": session.meta("shareId"),
        "stoken": session.meta("stoken"),
        "pdir_fid": pdir_fid,
        "to_pdir_fid": target,
        "fid_list": files.iter().map(|file| file.id.clone()).collect::<Vec<_>>(),
        "fid_token_list": files.iter().map(|file| file.token.clone()).collect::<Vec<_>>(),
        "scene": "link",
    });
    let data = ctx.post("share/sharepage/save", &body, cookie, &[]).await?;
    let task_id = data.str("task_id");
    require(
        !task_id.is_empty(),
        format!("{}转存未返回任务 ID", short),
    )?;
    let task = poll(conn, ctx, &task_id, cookie).await?;
    let save_as = task.obj("save_as");
    let ids = match save_as.get("save_as_top_fids") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|value| interpolate(Some(value)))
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    Ok(ids)
}

/// `QuarkUcConnector.createFolder`.
pub(crate) async fn create_folder_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    parent: &str,
    name: &str,
    credential: &Credential,
) -> AppResult<CloudFile> {
    personal(session)?;
    let fid = folder_op(conn, ctx, parent, name, &credential.primary()).await?;
    Ok(CloudFile::new(fid, name).directory(true).parent(parent))
}

/// `QuarkUcConnector.rename`.
pub(crate) async fn rename_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    file: &CloudFile,
    name: &str,
    credential: &Credential,
) -> AppResult<()> {
    personal(session)?;
    let cookie = credential.primary();
    let result = ctx
        .post(
            "file/rename",
            &json!({ "fid": file.id, "file_name": name }),
            &cookie,
            &[],
        )
        .await?;
    finish_mutation(conn, ctx, &result, &cookie).await?;
    let parent = if file.parent_id.is_empty() {
        session.root_id.clone()
    } else {
        file.parent_id.clone()
    };
    let file_id = file.id.clone();
    let expected = name.to_string();
    let visible = move |items: &[CloudFile]| {
        items
            .iter()
            .any(|item| item.id == file_id && item.name == expected)
    };
    await_visible(conn, ctx, session, &parent, credential, &visible).await
}

/// `QuarkUcConnector.move`.
pub(crate) async fn move_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    files: &[CloudFile],
    target: &str,
    credential: &Credential,
) -> AppResult<()> {
    personal(session)?;
    let cookie = credential.primary();
    let result = ctx
        .post(
            "file/move",
            &json!({
                "action_type": 1,
                "to_pdir_fid": target,
                "filelist": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                "exclude_fids": [],
            }),
            &cookie,
            &[],
        )
        .await?;
    finish_mutation(conn, ctx, &result, &cookie).await?;
    let ids: HashSet<String> = files.iter().map(|f| f.id.clone()).collect();
    let visible = move |items: &[CloudFile]| {
        let present: HashSet<String> = items.iter().map(|item| item.id.clone()).collect();
        ids.iter().all(|id| present.contains(id))
    };
    await_visible(conn, ctx, session, target, credential, &visible).await
}

/// `QuarkUcConnector.delete`.
pub(crate) async fn delete_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    files: &[CloudFile],
    credential: &Credential,
) -> AppResult<()> {
    personal(session)?;
    let cookie = credential.primary();
    let result = ctx
        .post(
            "file/delete",
            &json!({
                "action_type": 2,
                "filelist": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                "exclude_fids": [],
            }),
            &cookie,
            &[],
        )
        .await?;
    finish_mutation(conn, ctx, &result, &cookie).await
}

/// `QuarkUcConnector.saveShare`.
pub(crate) async fn save_share_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    files: &[CloudFile],
    target: &str,
    credential: &Credential,
) -> AppResult<()> {
    require(session.mode == BrowseMode::Share, "请打开分享链接")?;
    let ids = conn
        .save_shared_files(ctx, session, files, target, &credential.primary())
        .await?;
    require(
        !ids.is_empty(),
        format!("{}转存完成但未返回新文件 ID", conn.shared().short()),
    )?;
    Ok(())
}

/// `QuarkUcConnector.createShare`.
pub(crate) async fn create_share_op<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    files: &[CloudFile],
    options: &ShareOptions,
    credential: &Credential,
) -> AppResult<ShareCreation> {
    personal(session)?;
    let shared = conn.shared();
    let quark = conn.quark();
    let short = shared.short();
    let cookie = credential.primary();
    let passcode = options.passcode.clone().unwrap_or_default();
    let title = if options.title.is_empty() {
        files
            .first()
            .map(|file| file.name.clone())
            .unwrap_or_else(|| "分享文件".to_string())
    } else {
        options.title.clone()
    };
    let mut body = Json::new();
    body.insert(
        "fid_list".to_string(),
        json!(files.iter().map(|f| f.id.clone()).collect::<Vec<_>>()),
    );
    body.insert("title".to_string(), json!(title));
    body.insert(
        "url_type".to_string(),
        json!(if passcode.is_empty() { 1 } else { 2 }),
    );
    body.insert(
        "expired_type".to_string(),
        json!(match options.expiry_days {
            Some(1) => 2,
            Some(7) => 3,
            Some(30) => 4,
            _ => 1,
        }),
    );
    if quark {
        body.insert("support_error_code".to_string(), json!(["41060"]));
    } else {
        body.insert("public_search".to_string(), json!(0));
    }
    if !passcode.is_empty() {
        body.insert("passcode".to_string(), json!(passcode));
    }
    let data = ctx
        .post("share", &Value::Object(body), &cookie, &[])
        .await?;
    let task_id = data.str("task_id");
    require(!task_id.is_empty(), "创建分享未返回任务 ID")?;
    let task = poll(conn, ctx, &task_id, &cookie).await?;
    let id = task.str("share_id");
    require(!id.is_empty(), "创建分享完成但未返回分享 ID")?;
    let info = ctx
        .post("share/password", &json!({ "share_id": id }), &cookie, &[])
        .await?;
    let share_url = info.str("share_url");
    let url = if share_url.is_empty() {
        format!("{}/s/{}", shared.origin(), id)
    } else {
        share_url
    };
    let info_passcode = info.str("passcode");
    let code = if info_passcode.is_empty() {
        passcode
    } else {
        info_passcode
    };
    let _ = short;
    Ok(ShareCreation::new(url, code, options.title.clone()))
}
