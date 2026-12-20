//! `wenxi-http`: the Rust port of `lib/data/http.dart`.
//!
//! Provides a `JsonHttp` client with the same request/response shape as the
//! Dart implementation: plain text bodies, lower-cased response headers,
//! bounded `peek` reads, upload streaming, cancellation checkpoints and
//! retry helpers. Providers depend on this crate instead of raw reqwest.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::Method;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use wenxi_core::error::{AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, Json, JsonExt};

pub mod browser_ua;
pub mod log;
pub mod retry;

pub use browser_ua::{CloudBrowserUa, DesktopBrowserUa, DesktopBrowserUaPool};
pub use retry::{read_retry_scope, ReadRetryAttempt, ReadRetryScope};

#[derive(Debug, Clone)]
pub struct HttpResult {
    pub status: u16,
    pub body: String,
    pub headers: HashMap<String, Vec<String>>,
}

impl HttpResult {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self { status, body: body.into(), headers: HashMap::new() }
    }

    pub fn successful(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn header(&self, key: &str) -> String {
        self.headers
            .get(&key.to_lowercase())
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
    }

    pub fn json(&self) -> AppResult<Json> {
        match serde_json::from_str::<Value>(&self.body) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(AppError::new("服务响应格式错误")),
            Err(_) => Err(AppError::new(format!(
                "服务响应不是有效 JSON（HTTP {}）",
                self.status
            ))),
        }
    }
}

/// Body for a request. Text bodies cover JSON and form payloads; uploads use
/// `HttpUpload`.
#[derive(Debug, Clone)]
pub enum RequestBody {
    Text(String),
    Bytes(Vec<u8>),
    Upload(HttpUpload),
}

impl From<&str> for RequestBody {
    fn from(value: &str) -> Self {
        Self::Text(value.to_string())
    }
}

impl From<String> for RequestBody {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&Value> for RequestBody {
    fn from(value: &Value) -> Self {
        Self::Text(value.to_string())
    }
}

pub type UploadOpen =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn futures::Stream<Item = AppResult<Bytes>> + Send>> + Send + Sync>;
pub type UploadProgress = Arc<dyn Fn(i64, i64) + Send + Sync>;

/// Streaming upload used for multipart or raw-body file transfers.
#[derive(Clone)]
pub struct HttpUpload {
    pub open: UploadOpen,
    pub length: i64,
    pub fields: Option<HashMap<String, String>>,
    pub file_name: String,
    pub field_name: String,
    pub on_progress: Option<UploadProgress>,
    pub binary_response: bool,
}

impl std::fmt::Debug for HttpUpload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpUpload")
            .field("length", &self.length)
            .field("fields", &self.fields)
            .field("file_name", &self.file_name)
            .field("field_name", &self.field_name)
            .finish()
    }
}

struct Inner {
    client: reqwest::Client,
    no_redirect: reqwest::Client,
    cancel: Mutex<Option<CancellationToken>>,
    default_headers: Mutex<HashMap<String, String>>,
}

/// Async JSON/HTTP client shared by all providers. Cheap to clone.
#[derive(Clone)]
pub struct JsonHttp {
    inner: Arc<Inner>,
}

impl Default for JsonHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonHttp {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(20))
            .read_timeout(std::time::Duration::from_secs(45))
            .redirect(Policy::limited(5))
            .cookie_store(true)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let no_redirect = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(20))
            .read_timeout(std::time::Duration::from_secs(45))
            .redirect(Policy::none())
            .cookie_store(true)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            inner: Arc::new(Inner {
                client,
                no_redirect,
                cancel: Mutex::new(None),
                default_headers: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        let http = Self::new();
        Self {
            inner: Arc::new(Inner {
                client: client.clone(),
                no_redirect: client,
                cancel: Mutex::new(None),
                default_headers: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn set_cancel_token(&self, token: Option<CancellationToken>) {
        if let Ok(mut guard) = self.inner.cancel.lock() {
            *guard = token;
        }
    }

    pub fn cancel_token(&self) -> Option<CancellationToken> {
        self.inner.cancel.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_default_header(&self, key: &str, value: &str) {
        if let Ok(mut guard) = self.inner.default_headers.lock() {
            guard.insert(key.to_string(), value.to_string());
        }
    }

    pub fn checkpoint(&self) -> AppResult<()> {
        if let Some(token) = self.cancel_token() {
            if token.is_cancelled() {
                return Err(AppError::cancelled());
            }
        }
        Ok(())
    }

    pub fn cancel(&self) {
        if let Some(token) = self.cancel_token() {
            token.cancel();
        }
    }

    fn build_headers(&self, headers: &HashMap<String, String>) -> HeaderMap {
        let mut map = HeaderMap::new();
        if let Ok(defaults) = self.inner.default_headers.lock() {
            for (k, v) in defaults.iter() {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    map.insert(name, value);
                }
            }
        }
        for (k, v) in headers {
            if v.is_empty() {
                continue;
            }
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.insert(name, value);
            }
        }
        map
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.checkpoint()?;
        let parsed = url::Url::parse(url)
            .map_err(|_| AppError::new("请求地址无效"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().unwrap_or("").is_empty()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(AppError::new("请求地址无效"));
        }
        let method = Method::from_bytes(method.to_uppercase().as_bytes())
            .map_err(|_| AppError::new("请求方法无效"))?;
        let client = if follow_redirects {
            &self.inner.client
        } else {
            &self.inner.no_redirect
        };
        let mut builder = client.request(method, parsed).headers(self.build_headers(headers));
        if let Some(ct) = content_type {
            builder = builder.header("Content-Type", ct);
        }
        if let Some(body) = body {
            builder = match body {
                RequestBody::Text(text) => builder.body(text),
                RequestBody::Bytes(bytes) => builder.body(bytes),
                RequestBody::Upload(upload) => self.attach_upload(builder, upload).await?,
            };
        }
        let token = self.cancel_token();
        let response_future = builder.send();
        let response = if let Some(token) = token {
            tokio::select! {
                result = response_future => result,
                _ = token.cancelled() => return Err(AppError::cancelled()),
            }
        } else {
            response_future.await
        };
        let response = response.map_err(map_reqwest_error)?;
        self.checkpoint()?;
        let status = response.status().as_u16();
        let mut header_map: HashMap<String, Vec<String>> = HashMap::new();
        for (name, value) in response.headers().iter() {
            let key = name.as_str().to_lowercase();
            if let Ok(text) = value.to_str() {
                header_map.entry(key).or_default().push(text.to_string());
            }
        }
        let bytes = response.bytes().await.map_err(map_reqwest_error)?;
        self.checkpoint()?;
        Ok(HttpResult {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            headers: header_map,
        })
    }

    async fn attach_upload(
        &self,
        mut builder: reqwest::RequestBuilder,
        upload: HttpUpload,
    ) -> AppResult<reqwest::RequestBuilder> {
        let progress = upload.on_progress.clone();
        let length = upload.length;
        let open = upload.open.clone();
        let make_stream = move |open: UploadOpen, progress: Option<UploadProgress>| {
            let stream = open();
            let mut sent: i64 = 0;
            stream.map(move |chunk| {
                let chunk = chunk.map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::Other, e.message)
                })?;
                sent += chunk.len() as i64;
                if let Some(cb) = &progress {
                    cb(sent, length);
                }
                Ok::<Bytes, std::io::Error>(chunk)
            })
        };
        if let Some(fields) = upload.fields {
            let mut form = reqwest::multipart::Form::new();
            for (k, v) in fields {
                form = form.text(k, v);
            }
            let stream = make_stream(open, progress);
            let part = reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(stream))
                .file_name(upload.file_name.clone());
            form = form.part(upload.field_name.clone(), part);
            Ok(builder.multipart(form))
        } else {
            builder = builder.header("Content-Length", length.to_string());
            let stream = make_stream(open, progress);
            Ok(builder.body(reqwest::Body::wrap_stream(stream)))
        }
    }

    /// Open a streaming GET response (used by SSE search and large downloads).
    pub async fn stream_get(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<reqwest::Response> {
        self.checkpoint()?;
        let parsed = url::Url::parse(url).map_err(|_| AppError::new("请求地址无效"))?;
        let request = self.inner.client.get(parsed).headers(self.build_headers(headers));
        request.send().await.map_err(map_reqwest_error)
    }

    pub async fn get(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.request("GET", url, None, headers, true, None).await
    }

    pub async fn post_json(
        &self,
        url: &str,
        body: &Value,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.request(
            "POST",
            url,
            Some(RequestBody::Text(body.to_string())),
            headers,
            true,
            Some("application/json; charset=utf-8"),
        )
        .await
    }

    pub async fn post_form(
        &self,
        url: &str,
        body: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.request(
            "POST",
            url,
            Some(RequestBody::Text(body.to_string())),
            headers,
            true,
            Some("application/x-www-form-urlencoded; charset=utf-8"),
        )
        .await
    }

    pub async fn post_json_read(
        &self,
        url: &str,
        body: &Value,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.post_json(url, body, headers).await
    }

    pub async fn post_form_read(
        &self,
        url: &str,
        body: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.post_form(url, body, headers).await
    }

    pub async fn read_request(
        &self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.request(method, url, body, headers, follow_redirects, content_type)
            .await
    }

    pub async fn mutation_request(
        &self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.request(method, url, body, headers, follow_redirects, content_type)
            .await
    }

    pub async fn peek(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
        max_bytes: usize,
        follow_redirects: bool,
    ) -> AppResult<HttpResult> {
        self.checkpoint()?;
        if max_bytes == 0 || max_bytes > 2 * 1024 * 1024 {
            return Err(AppError::new("检查读取大小无效"));
        }
        let mut request_headers = headers.clone();
        request_headers.insert("Range".to_string(), format!("bytes=0-{}", max_bytes - 1));
        let parsed = url::Url::parse(url).map_err(|_| AppError::new("请求地址无效"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AppError::new("请求地址无效"));
        }
        let client = if follow_redirects {
            &self.inner.client
        } else {
            &self.inner.no_redirect
        };
        let response = client
            .get(parsed)
            .headers(self.build_headers(&request_headers))
            .send()
            .await
            .map_err(map_reqwest_error)?;
        let status = response.status().as_u16();
        let mut header_map: HashMap<String, Vec<String>> = HashMap::new();
        for (name, value) in response.headers().iter() {
            let key = name.as_str().to_lowercase();
            if let Ok(text) = value.to_str() {
                header_map.entry(key).or_default().push(text.to_string());
            }
        }
        let mut bytes: Vec<u8> = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            self.checkpoint()?;
            let chunk = chunk.map_err(map_reqwest_error)?;
            let remaining = max_bytes.saturating_sub(bytes.len());
            if remaining == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
            if bytes.len() >= max_bytes {
                break;
            }
        }
        Ok(HttpResult {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            headers: header_map,
        })
    }
}

pub fn map_reqwest_error(error: reqwest::Error) -> AppError {
    if error.is_timeout() {
        AppError::new("连接超时，请稍后重试")
            .kind(ErrorKind::HttpTimeout)
            .retryable(true)
    } else if error.is_connect() {
        AppError::new("网络连接失败，请检查网络后重试")
            .kind(ErrorKind::HttpConnection)
            .retryable(true)
    } else if error.is_body() || error.is_decode() {
        AppError::new("网络连接失败，请检查网络后重试")
            .kind(ErrorKind::HttpConnection)
            .retryable(true)
    } else {
        AppError::new(error.to_string()).kind(ErrorKind::HttpConnection)
    }
}

/// Extract the JSON object at `data` when present, matching Dart's
/// `j['data'] is Map ? j.obj('data') : {'data': j['data']}` pattern.
pub fn data_map(json: &Json) -> Json {
    match json.get("data") {
        Some(Value::Object(_)) => json.obj("data"),
        Some(other) => {
            let mut map = Json::new();
            map.insert("data".into(), other.clone());
            map
        }
        None => Json::new(),
    }
}

/// Convenience builder for request headers from string pairs.
pub fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Header map merge helper.
pub fn merge_headers(
    base: &HashMap<String, String>,
    extra: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut out = base.clone();
    for (k, v) in extra {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Convenience used by tests and providers: parse a JSON object or empty map.
pub fn parse_json(body: &str) -> Json {
    serde_json::from_str::<Value>(body).map(|v| as_json(&v)).unwrap_or_default()
}

#[allow(dead_code)]
fn _unused_json_macro_check() -> Value {
    json!({})
}

#[allow(dead_code)]
pub(crate) fn _watch_marker() -> Option<watch::Sender<()>> {
    None
}
