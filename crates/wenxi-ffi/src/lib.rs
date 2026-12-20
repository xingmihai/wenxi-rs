//! `wenxi-ffi`: C ABI / JSON bridge used by the Flutter UI.
//!
//! The Flutter app keeps its Dart widgets and routing, but every core
//! operation (link parsing, cloud connectors, resource search, downloads) is
//! dispatched here to the Rust rewrite.  All calls use one entry point:
//!
//! ```text
//! wenxi_ffi_call("cloud", "{\"platform\":\"Quark\",\"method\":\"list\",...}")
//!   -> {"ok":true,"value":[...]} | {"ok":false,"error":{"message":...}}
//! ```
//!
//! Strings returned by `wenxi_ffi_call` must be released with
//! `wenxi_ffi_free_string`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};

use wenxi_core::error::{AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    CloudConnector, CloudFile, CloudPlatform, CloudSpace, Credential, DownloadSpec, ParsedLink,
    ShareOptions,
};
use wenxi_core::rapid_transfer::RapidTransferFile;
use wenxi_core::settings::AppSettings;
use wenxi_http::JsonHttp;
use wenxi_providers::default_connectors;
use wenxi_search::api::HttpResourceSearchApi;
use wenxi_search::models::{
    ResourceSearchBatch, ResourceSearchFileSelection, ResourceSearchHit,
};
use wenxi_core::downloads::{DownloadStatus, DownloadTask};
use wenxi_transfer::DownloadManager;

use base64::Engine;

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static STATE: OnceLock<Mutex<FfiState>> = OnceLock::new();

struct DownloadEntry {
    manager: Arc<DownloadManager>,
    task_id: String,
}

struct FfiState {
    connectors: HashMap<CloudPlatform, Arc<dyn CloudConnector>>,
    search: Arc<HttpResourceSearchApi>,
    downloads: HashMap<String, DownloadEntry>,
    probes: HashMap<String, Value>,
    default_download_dir: PathBuf,
    /// Connection settings requested by the Dart download manager.
    download_settings: AppSettings,
}

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("wenxi-core")
            .build()
            .expect("tokio runtime")
    })
}

fn state() -> &'static Mutex<FfiState> {
    STATE.get_or_init(|| {
        Mutex::new(FfiState {
            connectors: HashMap::new(),
            search: Arc::new(HttpResourceSearchApi::new(JsonHttp::new(), None)),
            downloads: HashMap::new(),
            probes: HashMap::new(),
            default_download_dir: std::env::temp_dir().join("wenxi-downloads"),
            download_settings: AppSettings::default(),
        })
    })
}

/// Initialise the core.  `config` is a JSON object:
/// `{"downloadDir": "...", "searchEndpoint": "...", "searchClientId": "..."}`.
/// Returns 0 on success.
#[no_mangle]
pub extern "C" fn wenxi_ffi_init(config: *const c_char) -> i32 {
    let text = if config.is_null() {
        "{}"
    } else {
        unsafe { CStr::from_ptr(config) }.to_str().unwrap_or("{}")
    };
    let args = parse_json(text).unwrap_or_default();
    let http = JsonHttp::new();
    let connectors = default_connectors(&http);
    let endpoint = args.str("searchEndpoint");
    let endpoint = if endpoint.is_empty() {
        None
    } else {
        Some(endpoint)
    };
    let mut search = HttpResourceSearchApi::new(http.clone(), endpoint.as_deref());
    let client_id = args.str("searchClientId");
    if !client_id.is_empty() {
        search = search.with_client_id(client_id);
    }
    let download_dir = args.str("downloadDir");
    let default_download_dir = if download_dir.is_empty() {
        std::env::temp_dir().join("wenxi-downloads")
    } else {
        PathBuf::from(download_dir)
    };
    let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
    if !guard.connectors.is_empty() {
        // Already initialised for this process: keep connector state (cookies,
        // download managers) across calls from different Dart isolates.
        return 0;
    }
    guard.connectors = connectors;
    guard.search = Arc::new(search);
    guard.default_download_dir = default_download_dir;
    0
}

/// Dispatch one JSON method.  Returns a JSON string; free it with
/// `wenxi_ffi_free_string`.
#[no_mangle]
pub extern "C" fn wenxi_ffi_call(method: *const c_char, args: *const c_char) -> *mut c_char {
    let method = if method.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(method) }.to_str().unwrap_or("").to_string()
    };
    let args_text = if args.is_null() {
        "{}"
    } else {
        unsafe { CStr::from_ptr(args) }.to_str().unwrap_or("{}")
    };
    let args = parse_json(args_text).unwrap_or_default();
    let result = std::panic::catch_unwind(|| {
        runtime().block_on(dispatch(&method, args))
    });
    let text = match result {
        Ok(Ok(value)) => json!({"ok": true, "value": value}).to_string(),
        Ok(Err(error)) => error_json(&error).to_string(),
        Err(_) => error_json(&AppError::new("Rust 核心发生内部错误")).to_string(),
    };
    CString::new(text)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":{\"message\":\"内部错误\"}}").unwrap())
        .into_raw()
}

#[no_mangle]
pub extern "C" fn wenxi_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

fn parse_json(text: &str) -> Option<Json> {
    serde_json::from_str::<Value>(text).ok().map(|v| as_json(&v))
}

fn error_json(error: &AppError) -> Value {
    let kind = match error.kind {
        ErrorKind::AccountLoginRequired => "loginRequired",
        ErrorKind::UcTvAuthorizationRequired => "ucAuthorizationRequired",
        ErrorKind::DownloadNetworkPolicy => "downloadNetworkPolicy",
        ErrorKind::RapidTransferUnavailable => "rapidTransferUnavailable",
        ErrorKind::HttpConnection => "httpConnection",
        ErrorKind::HttpTimeout => "httpTimeout",
        ErrorKind::HttpCancelled => "httpCancelled",
        ErrorKind::HttpStatus => "httpStatus",
        ErrorKind::WriteUnknown => "writeUnknown",
        ErrorKind::Validation => "validation",
        ErrorKind::General => "general",
    };
    json!({
        "ok": false,
        "error": {
            "message": error.message,
            "kind": kind,
            "retryable": error.retryable,
            "requestNotSent": error.request_not_sent,
            "status": error.status,
            "retryAfter": error.retry_after,
            "mayHaveSaved": error.may_have_saved,
        }
    })
}

async fn dispatch(method: &str, args: Json) -> AppResult<Value> {
    match method {
        "links.parse" => {
            let text = args.str("text");
            let links = wenxi_core::links::LinkParser::parse(&text);
            Ok(Value::Array(
                links.iter().map(|l| Value::Object(l.to_json())).collect(),
            ))
        }
        "links.normalize" => {
            let url = wenxi_core::links::LinkParser::normalize(&args.str("url"))?;
            Ok(Value::String(url))
        }
        "links.shareId" => {
            let platform = platform_from(&args)?;
            let url = args.str("url");
            Ok(match wenxi_core::links::LinkParser::share_id(platform, &url) {
                Some(id) => Value::String(id),
                None => Value::Null,
            })
        }
        "cloud" => cloud(args).await,
        "search.recommendations" => {
            let exclude = int_array(args.get("exclude"));
            let refresh = args.boolean("refresh");
            let hits = search_api()?.recommendations(&exclude, refresh).await?;
            Ok(hits_json(&hits))
        }
        "search.catalog" => {
            let refresh_section = args.str("refreshSection");
            let exclude = int_array(args.get("exclude"));
            let catalog = search_api()?.catalog(&refresh_section, &exclude).await?;
            Ok(catalog_json(&catalog))
        }
        "search.searchOnce" => {
            let keyword = args.str("keyword");
            let batch = search_api()?.search_once(&keyword).await?;
            Ok(batch_json(&batch))
        }
        "search.searchStream" => {
            let keyword = args.str("keyword");
            let batches = search_api()?.search_stream(&keyword, None).await?;
            Ok(Value::Array(batches.iter().map(batch_json).collect()))
        }
        "search.open" => {
            let hit_raw = args.get("hit").cloned().unwrap_or(Value::Null);
            let hit = ResourceSearchHit::from_raw(&hit_raw)?;
            let selection_raw = args.obj("selection");
            let selection = ResourceSearchFileSelection {
                file_id: selection_raw.str("file_id"),
                parent_id: selection_raw.str("parent_id"),
                name: selection_raw.str("name"),
                size: selection_raw.integer("size"),
            };
            let result = search_api()?.open(&hit, &selection).await?;
            Ok(open_result_json(&result))
        }
        "download.open" => download_open(&args),
        "download.begin" => download_begin(args).await,
        "download.snapshot" => download_snapshot(args).await,
        "download.pause" => download_pause(args).await,
        "download.resume" => download_resume(args).await,
        "download.remove" => download_remove(args).await,
        "download.version" => Ok(json!({
            "directOutput": true,
            "sourceNetworkPolicy": true,
            "taskCacheRoots": true,
            "ed2k": false,
            "core": "rust",
        })),
        "httpProbeStart" => http_probe_start(args).await,
        "httpProbeStatus" => {
            let id = args.str("id");
            let guard = state().lock().unwrap_or_else(|e| e.into_inner());
            Ok(guard
                .probes
                .get(&id)
                .cloned()
                .unwrap_or_else(|| json!({"status": "running"})))
        }
        "httpProbeStop" => {
            let id = args.str("id");
            let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
            guard.probes.remove(&id);
            Ok(Value::Null)
        }
        _ => Err(AppError::new(format!("未知方法：{method}"))),
    }
}

async fn http_probe_start(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    let url = args.str("url");
    let headers: HashMap<String, String> = args.strings("headers");
    let read_limit = args.integer("readLimit");
    let client = wenxi_transfer::http::download_client();
    let mut request = client.get(&url);
    for (key, value) in &headers {
        request = request.header(key.as_str(), value.as_str());
    }
    let result = match request.send().await {
        Ok(response) => {
            let code = response.status().as_u16();
            let mut map = serde_json::Map::new();
            for (key, value) in response.headers() {
                if let Ok(text) = value.to_str() {
                    map.insert(key.as_str().to_lowercase(), Value::String(text.to_string()));
                }
            }
            let mut body = String::new();
            if read_limit > 0 {
                let bytes = response.bytes().await.unwrap_or_default();
                let take = bytes.len().min(read_limit as usize);
                body = base64::engine::general_purpose::STANDARD.encode(&bytes[..take]);
            }
            let host = url::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            let hls_path = url
                .split('?')
                .next()
                .unwrap_or("")
                .to_lowercase()
                .ends_with(".m3u8");
            json!({
                "status": "done",
                "code": code,
                "headers": Value::Object(map),
                "body": body,
                "hlsPath": hls_path,
                "host": host,
            })
        }
        Err(error) => {
            let message = error.to_string();
            let certificate = message.to_lowercase().contains("certificate");
            json!({
                "status": "error",
                "errorKind": if certificate { "certificate" } else { "network" },
                "retryable": true,
                "error": message,
            })
        }
    };
    let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
    guard.probes.insert(id, result.clone());
    Ok(result)
}

fn platform_from(args: &Json) -> AppResult<CloudPlatform> {
    let raw = args.str("platform");
    CloudPlatform::from_key(&raw)
        .ok_or_else(|| AppError::new("未知网盘平台"))
}

fn search_api() -> AppResult<Arc<HttpResourceSearchApi>> {
    let guard = state().lock().unwrap_or_else(|e| e.into_inner());
    Ok(guard.search.clone())
}

fn credential_from(args: &Json) -> Option<Credential> {
    args.get("credential")
        .filter(|v| !v.is_null())
        .map(|v| Credential::from_json(&as_json(v)))
}

fn file_from(args: &Json, key: &str) -> AppResult<CloudFile> {
    let value = args.get(key).cloned().unwrap_or(Value::Null);
    if value.is_null() {
        return Err(AppError::new("缺少文件信息"));
    }
    Ok(CloudFile::from_json(&as_json(&value)))
}

fn files_from(args: &Json) -> AppResult<Vec<CloudFile>> {
    let Some(Value::Array(items)) = args.get("files") else {
        return Ok(Vec::new());
    };
    Ok(items.iter().map(|v| CloudFile::from_json(&as_json(v))).collect())
}

fn session_from(args: &Json) -> AppResult<wenxi_core::models::BrowseSession> {
    let value = args.get("session").cloned().unwrap_or(Value::Null);
    if value.is_null() {
        return Err(AppError::new("缺少浏览会话"));
    }
    wenxi_core::models::BrowseSession::from_json(&as_json(&value))
}

async fn cloud(args: Json) -> AppResult<Value> {
    let platform = platform_from(&args)?;
    let connector = {
        let guard = state().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .connectors
            .get(&platform)
            .cloned()
            .ok_or_else(|| AppError::new(format!("{} 连接器未注册", platform.label())))?
    };
    let credential = credential_from(&args);
    let method = args.str("method");
    match method.as_str() {
        "account" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let account = connector.account(&cred).await?;
            Ok(json!({
                "nickname": account.nickname,
                "used": account.used,
                "total": account.total,
            }))
        }
        "openShare" => {
            let link = ParsedLink::from_json(&as_json(args.get("link").unwrap_or(&Value::Null)));
            let session = connector.open_share(&link, credential.as_ref()).await?;
            Ok(Value::Object(session.to_json()))
        }
        "openPersonal" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let session = connector.open_personal(&cred).await?;
            Ok(Value::Object(session.to_json()))
        }
        "personalSpaces" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let spaces = connector.personal_spaces(&cred).await?;
            Ok(spaces_json(&spaces))
        }
        "openPersonalSpace" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let space = space_from(&args)?;
            let session = connector.open_personal_space(&space, &cred).await?;
            Ok(Value::Object(session.to_json()))
        }
        "familySpaces" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let spaces = connector.family_spaces(&cred).await?;
            Ok(spaces_json(&spaces))
        }
        "openFamily" => {
            let cred = credential
                .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
            let space = space_from(&args)?;
            let session = connector.open_family(&space, &cred).await?;
            Ok(Value::Object(session.to_json()))
        }
        "list" => {
            let session = session_from(&args)?;
            let parent = args.str("parentId");
            let files = connector.list(&session, &parent, credential.as_ref()).await?;
            Ok(files_json(&files))
        }
        "listPage" => {
            let session = session_from(&args)?;
            let parent = args.str("parentId");
            let cursor = args.str("cursor");
            let cursor = if cursor.is_empty() { None } else { Some(cursor) };
            let page = connector
                .list_page(&session, &parent, credential.as_ref(), cursor.as_deref())
                .await?;
            Ok(json!({
                "files": files_json(&page.files),
                "nextCursor": page.next_cursor,
            }))
        }
        "download" => {
            let session = session_from(&args)?;
            let file = file_from(&args, "file")?;
            let spec = connector.download(&session, &file, credential.as_ref()).await?;
            Ok(Value::Object(spec.to_json()))
        }
        "playback" => {
            let session = session_from(&args)?;
            let file = file_from(&args, "file")?;
            let spec = connector.playback(&session, &file, credential.as_ref()).await?;
            Ok(Value::Object(spec.to_json()))
        }
        "createFolder" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let parent = args.str("parentId");
            let name = args.str("name");
            let file = connector.create_folder(&session, &parent, &name, &cred).await?;
            Ok(Value::Object(file.to_json()))
        }
        "rename" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let file = file_from(&args, "file")?;
            let name = args.str("name");
            connector.rename(&session, &file, &name, &cred).await?;
            Ok(Value::Null)
        }
        "move" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let files = files_from(&args)?;
            let target = args.str("target");
            connector.move_file(&session, &files, &target, &cred).await?;
            Ok(Value::Null)
        }
        "delete" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let files = files_from(&args)?;
            connector.delete(&session, &files, &cred).await?;
            Ok(Value::Null)
        }
        "createShare" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let files = files_from(&args)?;
            let raw = args.obj("options");
            let options = ShareOptions {
                title: raw.str("title"),
                expiry_days: raw.get("expiryDays").and_then(|v| v.as_i64()),
                passcode: raw.get("passcode").and_then(|v| v.as_str()).map(str::to_string),
            };
            let creation = connector
                .create_share(&session, &files, &options, &cred)
                .await?;
            Ok(json!({
                "url": creation.url,
                "passcode": creation.passcode,
                "title": creation.title,
            }))
        }
        "saveShare" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let files = files_from(&args)?;
            let target = args.str("target");
            connector.save_share(&session, &files, &target, &cred).await?;
            Ok(Value::Null)
        }
        "transferMd5" => {
            let session = session_from(&args)?;
            let file = file_from(&args, "file")?;
            let value = connector.transfer_md5(&session, &file, credential.as_ref()).await?;
            Ok(match value {
                Some(v) => Value::String(v),
                None => Value::Null,
            })
        }
        "rapidTransfer" => {
            let session = session_from(&args)?;
            let cred = require_credential(credential, platform)?;
            let parent = args.str("parentId");
            let raw = args.obj("file");
            let file = RapidTransferFile::new(raw.str("name"), raw.integer("size"), &raw.str("md5"))?;
            let result = connector.rapid_transfer(&session, &parent, &file, &cred).await?;
            Ok(json!({"fileId": result.file_id}))
        }
        "upload" => Err(AppError::new("上传文件需走 Flutter 文件通道，Rust 核心暂未接入")),
        other => Err(AppError::new(format!("未知网盘操作：{other}"))),
    }
}

fn require_credential(credential: Option<Credential>, platform: CloudPlatform) -> AppResult<Credential> {
    credential
        .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))
}

fn space_from(args: &Json) -> AppResult<CloudSpace> {
    let raw = args.obj("space");
    let id = raw.str("id");
    if id.is_empty() {
        return Err(AppError::new("存储空间信息不完整"));
    }
    Ok(CloudSpace {
        id,
        name: raw.str("name"),
    })
}

fn spaces_json(spaces: &[CloudSpace]) -> Value {
    Value::Array(
        spaces
            .iter()
            .map(|s| json!({"id": s.id, "name": s.name}))
            .collect(),
    )
}

fn files_json(files: &[CloudFile]) -> Value {
    Value::Array(files.iter().map(|f| Value::Object(f.to_json())).collect())
}

fn int_array(value: Option<&Value>) -> Vec<i64> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .collect(),
        _ => Vec::new(),
    }
}

fn hit_json(hit: &ResourceSearchHit) -> Value {
    json!({
        "title": hit.title,
        "url": hit.url,
        "cloud_name": hit.cloud_name,
        "password": hit.password,
        "description": hit.description,
        "source_name": hit.source_name,
        "datetime": hit.date,
        "open_ticket": hit.open_ticket,
        "pool_supported": hit.pool_supported,
        "recommendation_id": hit.recommendation_id,
        "category": hit.category,
        "cover_url": hit.cover_url,
        "links": hit.links.iter().map(|link| json!({
            "url": link.url,
            "cloud_name": link.cloud_name,
            "password": link.password,
            "open_ticket": link.open_ticket,
        })).collect::<Vec<_>>(),
    })
}

fn hits_json(hits: &[ResourceSearchHit]) -> Value {
    Value::Array(hits.iter().map(hit_json).collect())
}

fn batch_json(batch: &ResourceSearchBatch) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("results".into(), hits_json(&batch.items));
    map.insert("complete".into(), Value::Bool(batch.complete));
    Value::Object(map)
}

fn catalog_json(catalog: &wenxi_search::models::ResourceCatalog) -> Value {
    json!({
        "popular": hits_json(&catalog.popular),
        "categories": catalog.categories.iter().map(|c| json!({
            "id": c.id,
            "name": c.name,
            "results": hits_json(&c.resources),
        })).collect::<Vec<_>>(),
    })
}

fn open_result_json(result: &wenxi_search::models::ResourceSearchOpenResult) -> Value {
    json!({
        "hit": hit_json(&result.hit),
        "mode": result.mode,
        "reason": result.reason,
        "message": result.message,
        "transfer_scope": result.transfer_scope,
        "source_file_id": result.source_file_id,
    })
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

fn download_open(args: &Json) -> AppResult<Value> {
    let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
    let cache = args.str("cacheDir");
    let storage = args.str("storageDir");
    if !cache.is_empty() {
        guard.default_download_dir = PathBuf::from(cache);
    } else if !storage.is_empty() {
        guard.default_download_dir = PathBuf::from(storage);
    }
    Ok(json!({"key": args.str("key")}))
}

fn download_entry(id: &str) -> AppResult<(Arc<DownloadManager>, String)> {
    let guard = state().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .downloads
        .get(id)
        .map(|entry| (entry.manager.clone(), entry.task_id.clone()))
        .ok_or_else(|| AppError::new("下载任务不存在"))
}

async fn download_begin(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    if id.is_empty() {
        return Err(AppError::new("无效的下载任务编号"));
    }
    let existing = {
        let guard = state().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .downloads
            .get(&id)
            .map(|entry| (entry.manager.clone(), entry.task_id.clone()))
    };
    if let Some((manager, task_id)) = existing {
        manager.resume(&task_id).await.ok();
        return Ok(Value::Null);
    }
    let (spec, settings, output_dir) = {
        let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
        let output_path = args.str("outputPath");
        let mut cache_dir = args.str("cacheDir");
        if cache_dir.is_empty() {
            cache_dir = args.str("cacheRoot");
        }
        let mut spec = DownloadSpec::from_json(&args);
        let profile = args.str("connectionProfile");
        if !profile.is_empty() {
            spec.profile = Some(profile);
        }
        if spec.file_name.is_empty() {
            spec.file_name = file_name_from_url(&spec.url);
        }
        let output_dir = if !output_path.is_empty() {
            let path = PathBuf::from(&output_path);
            spec.file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| spec.file_name.clone());
            spec.relative_path = String::new();
            path.parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| guard.default_download_dir.clone())
        } else {
            spec.relative_path = id.clone();
            if cache_dir.is_empty() {
                guard.default_download_dir.clone()
            } else {
                PathBuf::from(cache_dir)
            }
        };
        let connections = args.integer("connections");
        let retries = args.integer("retries");
        let speed_limit = args.integer("speedLimit");
        let mut settings = guard.download_settings.clone();
        if connections > 0 {
            settings.threads = connections;
            settings.thread_overrides.clear();
        }
        if retries > 0 {
            settings.retries = retries;
        }
        settings.speed_limit = speed_limit.max(0);
        guard.download_settings = settings.clone();
        (spec, settings, output_dir)
    };
    let manager = Arc::new(DownloadManager::new(output_dir, settings));
    let task = manager.enqueue(spec).await;
    let task_id = task.id.clone();
    {
        let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
        guard.downloads.insert(
            id.clone(),
            DownloadEntry {
                manager: manager.clone(),
                task_id: task_id.clone(),
            },
        );
    }
    manager.start(&task_id).await?;
    Ok(Value::Null)
}

fn file_name_from_url(url: &str) -> String {
    let path = url.split('?').next().unwrap_or(url);
    let name = path
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("download.bin");
    name.to_string()
}

async fn download_snapshot(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    let (manager, task_id) = download_entry(&id)?;
    let task = manager
        .task(&task_id)
        .await
        .ok_or_else(|| AppError::new("下载任务不存在"))?;
    Ok(task_snapshot_json(&task))
}

fn task_snapshot_json(task: &DownloadTask) -> Value {
    let status = match task.status {
        DownloadStatus::Completed => "done",
        DownloadStatus::Running => "running",
        DownloadStatus::Paused => "pause",
        DownloadStatus::Failed => "error",
        DownloadStatus::Cancelled => "error",
        DownloadStatus::Pending => "pending",
    };
    let active = if task.status == DownloadStatus::Running {
        task.connections
    } else {
        0
    };
    let path = task
        .saved_path
        .clone()
        .or_else(|| task.destination.clone())
        .unwrap_or_default();
    json!({
        "status": status,
        "total": task.total,
        "downloaded": task.downloaded,
        "speed": task.speed,
        "totalConnections": task.connections,
        "activeConnections": active,
        "error": task.error,
        "errorKind": "",
        "retryable": task.status == DownloadStatus::Failed,
        "path": path,
        "name": task.spec.file_name,
        "relativePath": task.spec.relative_path,
        "uri": task.spec.url,
        "aliyun": {},
        "bt": {},
    })
}

async fn download_pause(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    let (manager, task_id) = download_entry(&id)?;
    manager.pause(&task_id).await?;
    Ok(Value::Null)
}

async fn download_resume(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    let (manager, task_id) = download_entry(&id)?;
    manager.resume(&task_id).await?;
    Ok(Value::Null)
}

async fn download_remove(args: Json) -> AppResult<Value> {
    let id = args.str("id");
    let entry = {
        let mut guard = state().lock().unwrap_or_else(|e| e.into_inner());
        guard.downloads.remove(&id)
    };
    if let Some(entry) = entry {
        let _ = entry.manager.cancel(&entry.task_id).await;
        let _ = entry.manager.remove(&entry.task_id).await;
    }
    Ok(Value::Null)
}
