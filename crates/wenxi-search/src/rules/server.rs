//! Port of `lib/data/parser_rules/server.dart`: the hub job protocol used by
//! server-executed parser rules (`execution.type == "server"`).
//!
//! The Dart client receives a `request` callback from `ParserRuleHub` and a
//! device-id callback.  In Rust the two callbacks plus the polling pause are
//! expressed through [`ParserHubTransport`], which the hub implements and
//! tests can mock offline.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::operation_progress::{OperationProgress, OperationStage};

use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::rule::ParserRule;

/// Request/device/pause callbacks used by [`ParserServerClient`].
#[async_trait]
pub trait ParserHubTransport: Send + Sync {
    /// Dart `ParserHubRequest`: authenticated hub API request returning `data`.
    async fn request(
        &self,
        path: &str,
        body: Option<Json>,
        headers: HashMap<String, String>,
    ) -> RuleResult<Json>;

    /// Stable device id for one parser site.
    async fn device(&self, site_id: &str) -> RuleResult<String>;

    /// Dart `RequestScope.wait`.
    async fn pause(&self, duration: Duration);
}

fn job_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{32}$").unwrap())
}

fn capability_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{64}$").unwrap())
}

/// Dart `ParserServerClient`.
#[derive(Debug, Clone, Default)]
pub struct ParserServerClient;

impl ParserServerClient {
    pub fn new() -> Self {
        Self
    }

    /// `ParserServerClient.hash(rule)`.
    pub fn hash(rule: &ParserRule) -> String {
        let text = serde_json::to_string(&Value::Object(rule.json().clone()))
            .unwrap_or_default();
        crypto::sha256_hex_str(&text)
    }

    /// `ParserServerClient.message(code)`.
    pub fn message(code: &str) -> String {
        match code {
            "UPSTREAM_DISABLED" => "原站未开放此业务或当前出口无权限，请切换其他通道",
            "interaction_required" => "该通道需要网页验证，请使用网页解析或切换通道",
            "quota_exhausted" => "该通道额度或请求频率受限，请稍后重试或切换通道",
            "share_rejected" => "分享链接或提取码无效，请确认分享仍可访问",
            "WORKER_OFFLINE" => "后台解析服务暂不可用，请稍后重试或切换通道",
            "JOB_BUSY" => "已有解析任务正在等待，请稍后重试",
            "JOB_TIMEOUT" => "后台解析等待超时，请稍后重新解析",
            "JOB_CANCELLED" => "解析任务已取消",
            "JOB_EXPIRED" => "解析结果已过期，请重新解析分享后下载",
            "JOB_NOT_FOUND" => "解析任务已失效，请重新解析分享",
            "JOB_NOT_READY" => "解析尚未完成，请重新打开分享",
            "RULE_CHANGED" => "解析规则已有更新，请重新解析分享",
            "RULE_FILE_MISMATCH" => "解析返回的文件不一致，请重新解析",
            "RULE_DOWNLOAD_URL" | "RULE_RESPONSE" => {
                "原站返回内容已变化，请切换通道或稍后重试"
            }
            "SESSION_REJECTED" => "解析会话已失效，请重新解析",
            _ => "该通道暂未完成解析，请稍后重试或切换通道",
        }
        .to_string()
    }

    fn ticket(state: &Json, rule_hash: &str) -> RuleResult<Json> {
        let job_id = state.str("jobId");
        let capability = state.str("capability");
        if !job_id_regex().is_match(&job_id)
            || !capability_regex().is_match(&capability)
            || state.str("ruleHash") != rule_hash
        {
            return Err(ParserRuleError::new(
                "JOB_NOT_FOUND",
                "分享解析状态已失效，请重新解析",
            ));
        }
        Ok(state.clone())
    }

    async fn request_retry(
        host: &dyn ParserHubTransport,
        path: &str,
        body: Option<Json>,
        headers: HashMap<String, String>,
    ) -> RuleResult<Json> {
        let mut attempt = 0;
        loop {
            match host.request(path, body.clone(), headers.clone()).await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let retryable = matches!(
                        error.code.as_str(),
                        "HUB_UNAVAILABLE" | "RULE_NETWORK"
                    );
                    if !retryable || attempt >= 1 {
                        return Err(error);
                    }
                    attempt += 1;
                    host.pause(Duration::from_millis(700)).await;
                }
            }
        }
    }

    async fn cancel(host: &dyn ParserHubTransport, state: &Json) {
        let path = format!("/v1/parser/jobs/{}/cancel", state.str("jobId"));
        let headers = HashMap::from([(
            "X-Parser-Job-Key".to_string(),
            state.str("capability"),
        )]);
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            host.request(&path, Some(Json::new()), headers),
        )
        .await;
    }

    /// `ParserServerClient.execute(rule, version, operation, input)`.
    pub async fn execute(
        &self,
        host: &dyn ParserHubTransport,
        rule: &ParserRule,
        version: i64,
        operation: &str,
        input: &Json,
    ) -> RuleResult<Json> {
        if !rule.runs_on_server() || !matches!(operation, "list" | "download") {
            return Err(ParserRuleError::new("INVALID_OPERATION", "后台解析操作无效"));
        }
        let rule_hash = Self::hash(rule);
        let previous = input.obj("state");
        if operation == "download" {
            let state = Self::ticket(&previous, &rule_hash)?;
            let job_id = state.str("jobId");
            let capability = state.str("capability");
            let file = input.obj("file");
            let path = format!("/v1/parser/jobs/{job_id}/download");
            let body = as_json(&json!({
                "fileId": file.str("fs_id"),
                "ruleHash": rule_hash,
            }));
            let headers = HashMap::from([("X-Parser-Job-Key".to_string(), capability)]);
            let result = Self::request_retry(host, &path, Some(body), headers).await?;
            rule.validate_result(operation, &result, input)?;
            let name = result.str("name");
            if !name.is_empty() && name != file.str("server_filename") {
                return Err(ParserRuleError::new(
                    "RULE_FILE_MISMATCH",
                    "解析文件名与所选文件不一致，请重新解析",
                ));
            }
            return Ok(result);
        }
        if !input.str("dir").is_empty() && input.str("dir") != "/" {
            return Err(ParserRuleError::new(
                "RULE_RESPONSE",
                "此通道返回平铺文件列表，请返回分享根目录",
            ));
        }

        let budget = Instant::now();
        let mut ticket: Option<Json> = None;
        let mut status: Option<Json> = None;
        let owns_job = previous.is_empty();
        let mut completed = false;
        let outcome: RuleResult<Json> = async {
            if owns_job {
                let idempotency = crypto::random_hex(16);
                let capability = crypto::random_hex(32);
                let device_id = host.device(&rule.site_id()).await?;
                let body = as_json(&json!({
                    "siteId": rule.site_id(),
                    "version": version,
                    "ruleHash": rule_hash,
                    "deviceId": device_id,
                    "capability": capability,
                    "input": {
                        "url": input.str("url"),
                        "pwd": input.str("pwd"),
                    },
                }));
                let headers =
                    HashMap::from([("Idempotency-Key".to_string(), idempotency)]);
                let created =
                    Self::request_retry(host, "/v1/parser/jobs", Some(body), headers)
                        .await?;
                let next_ticket = Self::ticket(
                    &as_json(&json!({
                        "jobId": created.str("id"),
                        "capability": capability,
                        "ruleHash": rule_hash,
                    })),
                    &rule_hash,
                )?;
                ticket = Some(next_ticket);
                status = Some(created);
            } else {
                ticket = Some(Self::ticket(&previous, &rule_hash)?);
            }
            loop {
                if budget.elapsed() > Duration::from_secs(365) {
                    return Err(ParserRuleError::new(
                        "JOB_TIMEOUT",
                        "后台解析等待超时，请稍后重新解析",
                    ));
                }
                let current_ticket = ticket.clone().unwrap_or_default();
                let job_id = current_ticket.str("jobId");
                let capability = current_ticket.str("capability");
                let current_status = match status.take() {
                    Some(value) => value,
                    None => {
                        let path = format!("/v1/parser/jobs/{job_id}");
                        let headers = HashMap::from([(
                            "X-Parser-Job-Key".to_string(),
                            capability,
                        )]);
                        Self::request_retry(host, &path, None, headers).await?
                    }
                };
                if current_status.str("id") != job_id
                    || current_status.str("siteId") != rule.site_id()
                    || current_status.str("ruleHash") != rule_hash
                {
                    return Err(ParserRuleError::new(
                        "RULE_FILE_MISMATCH",
                        "后台返回了不匹配的解析任务",
                    ));
                }
                let state = current_status.str("status");
                if state == "succeeded" {
                    let result = as_json(&json!({
                        "list": current_status.get("list").cloned().unwrap_or(Value::Null),
                        "state": Value::Object(current_ticket.clone()),
                    }));
                    rule.validate_result("list", &result, input)?;
                    completed = true;
                    return Ok(result);
                }
                if !matches!(state.as_str(), "queued" | "running") {
                    let code = match state.as_str() {
                        "expired" => "JOB_EXPIRED".to_string(),
                        "cancelled" => "JOB_CANCELLED".to_string(),
                        _ => {
                            let code = current_status.obj("error").str("code");
                            if code.is_empty() {
                                "upstream_unavailable".to_string()
                            } else {
                                code
                            }
                        }
                    };
                    let message = Self::message(&code);
                    return Err(ParserRuleError::new(code, message));
                }
                let stage = match current_status.str("stage").as_str() {
                    "queue" => OperationStage::ParserQueue,
                    "session" | "verify" => OperationStage::VerifyShare,
                    "file_list" => OperationStage::ReadFiles,
                    "batch_download" | "done" => OperationStage::DownloadLink,
                    _ => OperationStage::ServerParse,
                };
                let position = current_status.obj("progress").integer("position");
                OperationProgress::report_server_stage(
                    stage,
                    if position > 0 { Some(position) } else { None },
                );
                let poll_ms = current_status
                    .integer_or("pollAfterMs", 1500)
                    .clamp(1000, 5000);
                host.pause(Duration::from_millis(poll_ms as u64)).await;
            }
        }
        .await;

        if owns_job && !completed {
            if let Some(current) = &ticket {
                Self::cancel(host, current).await;
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use wenxi_core::json::JsonExt;

    fn server_rule() -> ParserRule {
        ParserRule::from_json(&as_json(&json!({
            "schema": 1,
            "engine": 2,
            "siteId": "mdx_convert",
            "name": "公益通道五",
            "authMode": "none",
            "allowedHosts": ["file.mdx.wang"],
            "downloadHosts": ["baidu.com"],
            "execution": {
                "type": "server",
                "adapter": "mdx_convert",
                "options": {"baseUrl": "https://file.mdx.wang"}
            }
        })))
        .unwrap()
    }

    struct MockHub {
        responses: Mutex<Vec<RuleResult<Json>>>,
        requests: Mutex<Vec<(String, Option<Json>, HashMap<String, String>)>>,
        pauses: Mutex<Vec<u64>>,
    }

    #[async_trait]
    impl ParserHubTransport for MockHub {
        async fn request(
            &self,
            path: &str,
            body: Option<Json>,
            headers: HashMap<String, String>,
        ) -> RuleResult<Json> {
            self.requests
                .lock()
                .unwrap()
                .push((path.to_string(), body, headers));
            let mut queue = self.responses.lock().unwrap();
            if queue.is_empty() {
                return Err(ParserRuleError::new("HUB_UNAVAILABLE", "没有预置响应"));
            }
            queue.remove(0)
        }

        async fn device(&self, site_id: &str) -> RuleResult<String> {
            Ok(format!("wenxi_device_{site_id}"))
        }

        async fn pause(&self, duration: Duration) {
            self.pauses
                .lock()
                .unwrap()
                .push(duration.as_millis() as u64);
        }
    }

    fn mock(_rule: &ParserRule, responses: Vec<RuleResult<Json>>) -> MockHub {
        MockHub {
            responses: Mutex::new(responses),
            requests: Mutex::new(Vec::new()),
            pauses: Mutex::new(Vec::new()),
        }
    }

    #[test]
    fn maps_server_error_codes() {
        assert!(ParserServerClient::message("JOB_BUSY").contains("等待"));
        assert!(ParserServerClient::message("RULE_DOWNLOAD_URL").contains("原站"));
        assert_eq!(
            ParserServerClient::message("unknown"),
            "该通道暂未完成解析，请稍后重试或切换通道"
        );
    }

    #[test]
    fn validates_job_tickets() {
        let rule = server_rule();
        let hash = ParserServerClient::hash(&rule);
        let good = as_json(&json!({
            "jobId": "b".repeat(32),
            "capability": "c".repeat(64),
            "ruleHash": hash,
        }));
        assert!(ParserServerClient::ticket(&good, &hash).is_ok());
        let mut bad = good.clone();
        bad.insert("jobId".into(), json!("not-hex"));
        assert_eq!(
            ParserServerClient::ticket(&bad, &hash).unwrap_err().code,
            "JOB_NOT_FOUND"
        );
        let mut bad = good.clone();
        bad.insert("capability".into(), json!("c".repeat(63)));
        assert_eq!(
            ParserServerClient::ticket(&bad, &hash).unwrap_err().code,
            "JOB_NOT_FOUND"
        );
        let mut bad = good.clone();
        bad.insert("ruleHash".into(), json!("0".repeat(64)));
        assert_eq!(
            ParserServerClient::ticket(&bad, &hash).unwrap_err().code,
            "JOB_NOT_FOUND"
        );
    }

    #[tokio::test]
    async fn executes_list_job_and_returns_state() {
        let rule = server_rule();
        let hash = ParserServerClient::hash(&rule);
        let job_id = "a".repeat(32);
        let created = as_json(&json!({
            "id": job_id,
            "siteId": "mdx_convert",
            "ruleHash": hash,
            "status": "queued",
            "stage": "queue",
            "progress": {"position": 2},
        }));
        let succeeded = as_json(&json!({
            "id": job_id,
            "siteId": "mdx_convert",
            "ruleHash": hash,
            "status": "succeeded",
            "list": [{
                "fs_id": "f1",
                "server_filename": "a.txt",
                "isdir": 0,
                "path": "/a.txt"
            }],
        }));
        let host = mock(&rule, vec![Ok(created), Ok(succeeded)]);
        let input = as_json(&json!({"url": "https://pan.baidu.com/s/abc", "pwd": "1234"}));
        let result = ParserServerClient::new()
            .execute(&host, &rule, 1, "list", &input)
            .await
            .unwrap();
        assert_eq!(
            result.obj("state").str("jobId"),
            job_id
        );
        assert_eq!(result.list("list").len(), 1);
        assert_eq!(
            result.list("list")[0].str("server_filename"),
            "a.txt"
        );
        let requests = host.requests.lock().unwrap();
        assert_eq!(requests[0].0, "/v1/parser/jobs");
        let idempotency = requests[0]
            .2
            .get("Idempotency-Key")
            .cloned()
            .unwrap_or_default();
        assert_eq!(idempotency.len(), 32);
        assert_eq!(requests[1].0, format!("/v1/parser/jobs/{job_id}"));
        assert_eq!(*host.pauses.lock().unwrap(), vec![1500]);
    }

    #[tokio::test]
    async fn download_job_checks_file_name_and_state() {
        let rule = server_rule();
        let hash = ParserServerClient::hash(&rule);
        let state = as_json(&json!({
            "jobId": "a".repeat(32),
            "capability": "b".repeat(64),
            "ruleHash": hash,
        }));
        let input = as_json(&json!({
            "state": state,
            "file": {"fs_id": "f1", "server_filename": "a.txt"},
        }));
        let mismatched = as_json(&json!({
            "fs_id": "f1",
            "urls": ["https://baidu.com/a?sign=1"],
            "ua": "",
            "name": "other.txt",
        }));
        let host = mock(&rule, vec![Ok(mismatched)]);
        let error = ParserServerClient::new()
            .execute(&host, &rule, 1, "download", &input)
            .await
            .unwrap_err();
        assert_eq!(error.code, "RULE_FILE_MISMATCH");

        let ok = as_json(&json!({
            "fs_id": "f1",
            "urls": ["https://baidu.com/a?sign=1"],
            "ua": "",
            "name": "a.txt",
        }));
        let host = mock(&rule, vec![Ok(ok)]);
        let result = ParserServerClient::new()
            .execute(&host, &rule, 1, "download", &input)
            .await
            .unwrap();
        assert_eq!(result.str("name"), "a.txt");
    }

    #[tokio::test]
    async fn retries_once_on_retryable_hub_error() {
        let rule = server_rule();
        let hash = ParserServerClient::hash(&rule);
        let job_id = "a".repeat(32);
        let created = as_json(&json!({
            "id": job_id,
            "siteId": "mdx_convert",
            "ruleHash": hash,
            "status": "succeeded",
            "list": [],
        }));
        let host = mock(
            &rule,
            vec![
                Err(ParserRuleError::new("HUB_UNAVAILABLE", "稍后重试")),
                Ok(created),
            ],
        );
        let input = as_json(&json!({"url": "https://pan.baidu.com/s/abc"}));
        let result = ParserServerClient::new()
            .execute(&host, &rule, 1, "list", &input)
            .await
            .unwrap();
        assert_eq!(result.obj("state").str("jobId"), job_id);
        assert_eq!(host.requests.lock().unwrap().len(), 2);
        assert_eq!(*host.pauses.lock().unwrap(), vec![700]);
    }
}
