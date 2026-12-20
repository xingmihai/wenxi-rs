//! Port of `lib/data/resource_search_api.dart` and `search_security.dart`.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use base64::Engine;
use futures::StreamExt;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, query, Json, JsonExt};
use wenxi_http::JsonHttp;

use crate::models::{
    ResourceCatalog, ResourceSearchBatch, ResourceSearchFileSelection, ResourceSearchHit,
    ResourceSearchOpenResult, SearchEventDecoder,
};

pub const DEFAULT_SEARCH_ENDPOINT: &str = "https://pan.dr7786.top";

pub struct HttpResourceSearchApi {
    pub http: JsonHttp,
    pub endpoint: String,
    client_id: String,
    security: RwLock<Option<(String, Instant)>>,
}

impl HttpResourceSearchApi {
    pub fn new(http: JsonHttp, endpoint: Option<&str>) -> Self {
        let endpoint = endpoint
            .unwrap_or(DEFAULT_SEARCH_ENDPOINT)
            .trim_end_matches('/')
            .to_string();
        Self {
            http,
            endpoint,
            client_id: random_client_id(),
            security: RwLock::new(None),
        }
    }

    pub fn with_client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = id.into();
        self
    }

    pub fn identity(&self) -> &str {
        &self.client_id
    }

    pub fn set_security_token(&self, token: &str, ttl_seconds: u64) {
        let expires = Instant::now() + Duration::from_secs(ttl_seconds.saturating_sub(5));
        *self.security.write().unwrap() = Some((token.to_string(), expires));
    }

    fn security_headers(&self) -> HashMap<String, String> {
        let guard = self.security.read().unwrap();
        match guard.as_ref() {
            Some((token, expires)) if Instant::now() < *expires => {
                HashMap::from([("X-Search-Session".to_string(), token.clone())])
            }
            _ => HashMap::new(),
        }
    }

    fn check_status(status: u16, value: &Json) -> AppResult<()> {
        if status == 403 && value.str("code") == "HUMAN_VERIFICATION_REQUIRED" {
            return Err(AppError::new("请完成安全验证后继续"));
        }
        if status == 429 {
            return Err(AppError::new("搜索较频繁，请稍等片刻再试"));
        }
        if status == 403 {
            return Err(AppError::new("搜索服务暂未开放，请稍后重试"));
        }
        require(
            status == 200,
            if value.str("message").is_empty() {
                "搜索服务暂时不可用，请稍后重试".to_string()
            } else {
                value.str("message")
            },
        )
    }

    fn parse_body(body: &str, limit: usize, too_large: &str) -> AppResult<Json> {
        require(body.len() <= limit, too_large)?;
        let value: Value = serde_json::from_str(body)
            .map_err(|_| AppError::new("搜索服务返回异常，请稍后重试"))?;
        Ok(as_json(&value))
    }

    pub async fn recommendations(
        &self,
        exclude: &[i64],
        refresh: bool,
    ) -> AppResult<Vec<ResourceSearchHit>> {
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if !exclude.is_empty() {
            pairs.push((
                "exclude",
                exclude
                    .iter()
                    .take(24)
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
        if refresh {
            pairs.push(("refresh", "1".to_string()));
        }
        let url = query(&format!("{}/api/v1/resources/recommendations", self.endpoint), &pairs);
        let response = self.http.get(&url, &HashMap::new()).await?;
        let value = Self::parse_body(&response.body, 512 * 1024, "推荐内容响应过大")?;
        Self::check_status(response.status, &value)?;
        Ok(ResourceSearchBatch::from_json(&value)?.items)
    }

    pub async fn catalog(
        &self,
        refresh_section: &str,
        exclude: &[i64],
    ) -> AppResult<ResourceCatalog> {
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if !refresh_section.is_empty() {
            pairs.push(("refresh_section", refresh_section.to_string()));
        }
        if !exclude.is_empty() {
            pairs.push((
                "exclude",
                exclude
                    .iter()
                    .take(24)
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
        let url = query(&format!("{}/api/v1/resources/catalog", self.endpoint), &pairs);
        let response = self.http.get(&url, &HashMap::new()).await?;
        if response.status == 404 {
            return Ok(ResourceCatalog {
                popular: self.recommendations(exclude, !refresh_section.is_empty()).await?,
                categories: Vec::new(),
            });
        }
        let value = Self::parse_body(&response.body, 4 * 1024 * 1024, "资源内容响应过大")?;
        Self::check_status(response.status, &value)?;
        ResourceCatalog::from_json(&value)
    }

    fn search_url(&self, path: &str, keyword: &str) -> String {
        query(
            &format!("{}/api/v1/{path}", self.endpoint),
            &[
                ("keyword", keyword.to_string()),
                ("scope", "all".to_string()),
                ("limit", "0".to_string()),
                ("format", "object".to_string()),
            ],
        )
    }

    /// Non-streaming search fallback.
    pub async fn search_once(&self, keyword: &str) -> AppResult<ResourceSearchBatch> {
        let url = self.search_url("search", keyword);
        let response = self.http.get(&url, &self.security_headers()).await?;
        require(response.body.len() <= 4 * 1024 * 1024, "搜索结果过大，请更换关键词")?;
        let value = Self::parse_body(&response.body, 4 * 1024 * 1024, "搜索结果过大，请更换关键词")?;
        Self::check_status(response.status, &value)?;
        ResourceSearchBatch::from_json(&value)
    }

    /// SSE search (`/api/v1/search/stream`), falling back to `search_once`.
    pub async fn search_stream(
        &self,
        keyword: &str,
        cancel: Option<CancellationToken>,
    ) -> AppResult<Vec<ResourceSearchBatch>> {
        let url = self.search_url("search/stream", keyword);
        let mut headers = self.security_headers();
        headers.insert("Accept".to_string(), "text/event-stream".to_string());
        let response = self.http.stream_get(&url, &headers).await?;
        let status = response.status().as_u16();
        if matches!(status, 404 | 405 | 406) {
            return Ok(vec![self.search_once(keyword).await?]);
        }
        if status != 200 {
            let body = response.text().await.unwrap_or_default();
            let value = Self::parse_body(&body, 65536, "搜索服务响应过大")?;
            Self::check_status(status, &value)?;
            return Err(AppError::new("搜索服务暂时不可用，请稍后重试"));
        }
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if !content_type.contains("text/event-stream") {
            return Ok(vec![self.search_once(keyword).await?]);
        }
        let mut decoder = SearchEventDecoder::new();
        let mut batches = Vec::new();
        let mut stream = response.bytes_stream();
        let mut complete = false;
        loop {
            let next = if let Some(token) = &cancel {
                tokio::select! {
                    item = stream.next() => item,
                    _ = token.cancelled() => return Err(AppError::new("搜索已停止")),
                }
            } else {
                stream.next().await
            };
            let Some(item) = next else {
                break;
            };
            let chunk = item.map_err(|e| AppError::new(format!("搜索连接中断，请检查网络后重试：{e}")))?;
            let text = String::from_utf8_lossy(&chunk);
            for value in decoder.push(&text)? {
                if value.str("type") == "error" {
                    let message = value.str("message");
                    return Err(AppError::new(if message.is_empty() {
                        "搜索暂时不可用".to_string()
                    } else {
                        message
                    }));
                }
                if !matches!(value.str("type").as_str(), "initial" | "update" | "complete") {
                    continue;
                }
                let batch = ResourceSearchBatch::from_json(&value)?;
                let done = batch.complete;
                batches.push(batch);
                if done {
                    complete = true;
                    break;
                }
            }
            if complete {
                break;
            }
        }
        if !complete {
            for value in decoder.finish()? {
                if value.str("type") == "error" {
                    return Err(AppError::new(value.str("message")));
                }
                let batch = ResourceSearchBatch::from_json(&value)?;
                let done = batch.complete;
                batches.push(batch);
                if done {
                    complete = true;
                    break;
                }
            }
        }
        if !complete && batches.is_empty() {
            return Err(AppError::new("搜索连接已断开，已找到的结果已保留"));
        }
        Ok(batches)
    }

    fn ticket_expired(ticket: &str) -> bool {
        let Some(payload) = ticket.split('.').nth(1) else {
            return false;
        };
        let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload))
        else {
            return false;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return false;
        };
        let map = as_json(&value);
        let exp = map.integer("exp");
        exp > 0 && exp <= chrono::Utc::now().timestamp()
    }

    /// Ask the backend to open a specific file (single-file transfer).
    pub async fn open(
        &self,
        hit: &ResourceSearchHit,
        selection: &ResourceSearchFileSelection,
    ) -> AppResult<ResourceSearchOpenResult> {
        require(
            !selection.file_id.is_empty() && !selection.name.is_empty(),
            "请重新选择具体文件预览",
        )?;
        let native = hit.open_ticket.is_empty() || Self::ticket_expired(&hit.open_ticket);
        let path = if native { "client/open/file" } else { "open/file" };
        let url = format!("{}/api/v1/search/{path}", self.endpoint);
        let mut body = Json::new();
        if !native {
            body.insert("ticket".into(), json!(hit.open_ticket));
        } else {
            body.insert("url".into(), json!(hit.url));
            body.insert("title".into(), json!(hit.title));
            body.insert("password".into(), json!(hit.password));
        }
        body.insert("selection".into(), Value::Object(selection.to_json()));
        let mut headers = self.security_headers();
        headers.insert("Accept".to_string(), "application/json".to_string());
        headers.insert("X-Resource-Client".to_string(), self.client_id.clone());
        let request = self
            .http
            .mutation_request(
                "POST",
                &url,
                Some(wenxi_http::RequestBody::Text(
                    Value::Object(body).to_string(),
                )),
                &headers,
                false,
                Some("application/json; charset=utf-8"),
            );
        let response = tokio::time::timeout(Duration::from_secs(20), request)
            .await
            .map_err(|_| AppError::new("转存暂时未完成，请稍后重试"))??;
        if matches!(response.status, 500 | 502 | 503 | 504)
            || (native && matches!(response.status, 404 | 405))
        {
            return Ok(ResourceSearchOpenResult {
                hit: hit.clone(),
                mode: "original".to_string(),
                reason: "backend_unavailable".to_string(),
                message: String::new(),
                transfer_scope: String::new(),
                source_file_id: String::new(),
            });
        }
        require(response.body.len() <= 128 * 1024, "转存服务响应过大")?;
        let value = Self::parse_body(&response.body, 128 * 1024, "转存服务响应过大")?;
        if response.status == 403 && value.str("code") == "HUMAN_VERIFICATION_REQUIRED" {
            return Err(AppError::new("请完成安全验证后继续"));
        }
        if matches!(response.status, 404 | 405) {
            return Err(AppError::new("搜索服务暂不支持单文件转存，请更新服务端后重试"));
        }
        if response.status == 429 {
            return Err(AppError::new("打开较频繁，请稍等片刻再试"));
        }
        require(
            response.status == 200
                && value.get("success").map(|v| v == &Value::Bool(true)).unwrap_or(false),
            if value.str("message").is_empty() {
                "转存暂时未完成，请稍后重试".to_string()
            } else {
                value.str("message")
            },
        )?;
        let result = ResourceSearchOpenResult::from_json(hit, &value.obj("data"))?;
        require(
            !result.transferred()
                || (result.transfer_scope == "file"
                    && result.source_file_id == selection.file_id),
            "转存服务未确认单文件范围，请更新服务端后重试",
        )?;
        Ok(result)
    }
}

fn random_client_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_ticket_detection() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(json!({"exp": 1}).to_string());
        let ticket = format!("a.{payload}.c");
        assert!(HttpResourceSearchApi::ticket_expired(&ticket));
        let future = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(json!({"exp": 4_102_444_800u64}).to_string());
        assert!(!HttpResourceSearchApi::ticket_expired(&format!("a.{future}.c")));
    }
}
