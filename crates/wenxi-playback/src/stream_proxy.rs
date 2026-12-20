//! Local HTTP stream proxy (port of `lib/playback/stream_proxy.dart`).
//!
//! Serves remote media under `http://127.0.0.1:<port>/stream/<token>` while
//! injecting provider headers and forwarding Range requests, so the media
//! backend (or an external player) can seek without receiving credentials.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures::StreamExt;
use serde_json::Value;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::models::DownloadSpec;

pub type RefreshFn = Arc<
    dyn Fn() -> Pin<Box<dyn std::future::Future<Output = AppResult<(String, HashMap<String, String>)>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct StreamSource {
    pub url: String,
    pub headers: HashMap<String, String>,
    pub refresh: Option<RefreshFn>,
    pub user_agent: Option<String>,
}

impl StreamSource {
    pub fn new(url: impl Into<String>, headers: HashMap<String, String>) -> Self {
        Self {
            url: url.into(),
            headers,
            refresh: None,
            user_agent: None,
        }
    }

    pub fn with_refresh(mut self, refresh: RefreshFn) -> Self {
        self.refresh = Some(refresh);
        self
    }
}

struct Inner {
    sources: RwLock<HashMap<String, StreamSource>>,
    client: reqwest::Client,
    port: AtomicU16,
    started: AtomicBool,
    shutdown: CancellationToken,
}

#[derive(Clone)]
pub struct StreamProxy {
    inner: Arc<Inner>,
}

impl Default for StreamProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamProxy {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            inner: Arc::new(Inner {
                sources: RwLock::new(HashMap::new()),
                client,
                port: AtomicU16::new(0),
                started: AtomicBool::new(false),
                shutdown: CancellationToken::new(),
            }),
        }
    }

    /// Start the local proxy server on 127.0.0.1 with an ephemeral port.
    pub async fn start(&self) -> AppResult<u16> {
        if self.inner.started.load(Ordering::SeqCst) {
            return Ok(self.inner.port.load(Ordering::SeqCst));
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| AppError::new(format!("无法启动播放代理：{e}")))?;
        let port = listener
            .local_addr()
            .map(|a| a.port())
            .map_err(|e| AppError::new(e.to_string()))?;
        self.inner.port.store(port, Ordering::SeqCst);
        self.inner.started.store(true, Ordering::SeqCst);
        let app = Router::new()
            .route("/stream/:token", get(stream_handler))
            .route("/health", get(|| async { "ok" }))
            .with_state(self.clone());
        let shutdown = self.inner.shutdown.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { shutdown.cancelled().await })
                .await;
        });
        Ok(port)
    }

    pub fn port(&self) -> u16 {
        self.inner.port.load(Ordering::SeqCst)
    }

    pub fn proxy_url(&self, token: &str) -> String {
        format!("http://127.0.0.1:{}/stream/{token}", self.port())
    }

    /// Register a stream source and return its local token.
    pub async fn add_source(&self, source: StreamSource) -> String {
        let token = wenxi_core::models::new_id().replace('-', "");
        self.inner.sources.write().await.insert(token.clone(), source);
        token
    }

    /// Register a DownloadSpec's URL + headers as a stream source.
    pub async fn add_spec(&self, spec: &DownloadSpec) -> String {
        let mut headers = spec.headers.clone();
        if spec.network_policy.is_some() {
            headers.insert("X-Wenxi-Network-Policy".into(), "1".into());
        }
        self.add_source(StreamSource::new(spec.url.clone(), headers)).await
    }

    pub async fn source(&self, token: &str) -> Option<StreamSource> {
        self.inner.sources.read().await.get(token).cloned()
    }

    pub async fn update_source(&self, token: &str, source: StreamSource) {
        let mut sources = self.inner.sources.write().await;
        if sources.contains_key(token) {
            sources.insert(token.to_string(), source);
        }
    }

    pub async fn remove(&self, token: &str) {
        self.inner.sources.write().await.remove(token);
    }

    pub async fn stop(&self) {
        self.inner.shutdown.cancel();
        self.inner.started.store(false, Ordering::SeqCst);
        self.inner.sources.write().await.clear();
    }

    pub fn is_running(&self) -> bool {
        self.inner.started.load(Ordering::SeqCst)
    }
}

async fn stream_handler(
    State(proxy): State<StreamProxy>,
    Path(token): Path<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let Some(mut source) = proxy.inner.sources.read().await.get(&token).cloned() else {
        return (StatusCode::NOT_FOUND, "stream not found").into_response();
    };
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let if_range = headers
        .get(header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let is_head = method == Method::HEAD;

    let mut attempt = 0;
    loop {
        let response = match send_upstream(
            &proxy.inner.client,
            &source,
            range.as_deref(),
            if_range.as_deref(),
            is_head,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("upstream error: {}", error.message),
                )
                    .into_response();
            }
        };
        let status = response.status().as_u16();
        if attempt == 0 && matches!(status, 401 | 403 | 410) {
            if let Some(refresh) = source.refresh.clone() {
                if let Ok((url, headers)) = refresh().await {
                    source.url = url;
                    source.headers = headers;
                    proxy.inner.sources.write().await.insert(token.clone(), source.clone());
                    attempt += 1;
                    continue;
                }
            }
        }
        let mut builder = Response::builder().status(status);
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::ETAG,
            header::LAST_MODIFIED,
            header::CACHE_CONTROL,
        ] {
            if let Some(value) = response.headers().get(&name) {
                builder = builder.header(name, value.clone());
            }
        }
        builder = builder.header("X-Content-Type-Options", "nosniff");
        if is_head {
            let _ = response.bytes().await;
            return builder.body(Body::empty()).unwrap_or_else(|_| {
                (StatusCode::INTERNAL_SERVER_ERROR, "response error").into_response()
            });
        }
        let stream = response.bytes_stream().map(|chunk| {
            chunk.map_err(|error| std::io::Error::new(std::io::ErrorKind::Other, error.to_string()))
        });
        return builder.body(Body::from_stream(stream)).unwrap_or_else(|_| {
            (StatusCode::INTERNAL_SERVER_ERROR, "response error").into_response()
        });
    }
}

async fn send_upstream(
    client: &reqwest::Client,
    source: &StreamSource,
    range: Option<&str>,
    if_range: Option<&str>,
    head: bool,
) -> AppResult<reqwest::Response> {
    let method = if head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };
    let mut request = client.request(method, &source.url);
    for (key, value) in &source.headers {
        if key.eq_ignore_ascii_case("content-length")
            || key.eq_ignore_ascii_case("host")
            || key.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        request = request.header(key, value);
    }
    if let Some(ua) = &source.user_agent {
        request = request.header("User-Agent", ua);
    }
    if let Some(range) = range {
        request = request.header("Range", range);
    }
    if let Some(if_range) = if_range {
        request = request.header("If-Range", if_range);
    }
    request = request.header("Accept-Encoding", "identity");
    request
        .send()
        .await
        .map_err(wenxi_http::map_reqwest_error)
}

/// Build a source from a DownloadSpec, including a refresh callback that asks
/// the application to re-resolve an expired URL.
pub async fn source_from_spec(
    spec: &DownloadSpec,
    refresh: Option<RefreshFn>,
) -> StreamSource {
    let mut source = StreamSource::new(spec.url.clone(), spec.headers.clone());
    source.refresh = refresh;
    source
}

/// Express a JSON value as a stream token map (for diagnostics).
pub fn source_summary(value: &Value) -> String {
    value
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}
