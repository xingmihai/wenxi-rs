//! Port of `lib/data/parser_rules/engine.dart`: dispatches v4 rules to the
//! workflow engine and executes v3 client rules with `RuleExpression`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_http::{JsonHttp, RequestBody};

use super::codecs::{form_json, query_json, ParserRuleCodecs};
use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::http::RuleTransport;
use super::rule::{ParserRule, RuleExpression};
use super::site_protection::ParserSiteProtection;
use super::workflow::WorkflowEngine;

pub struct ParserRuleEngine {
    transport: Arc<dyn RuleTransport>,
}

fn step_value(step: &Json, key: &str) -> Value {
    match step.get(key) {
        None | Some(Value::Null) => json!({}),
        Some(value) => value.clone(),
    }
}

fn set_step(scope: &mut Json, id: &str, value: Value) {
    if let Some(Value::Object(steps)) = scope.get_mut("steps") {
        steps.insert(id.to_string(), value);
    }
}

impl ParserRuleEngine {
    pub fn new(http: JsonHttp) -> Self {
        Self { transport: Arc::new(http) }
    }

    pub fn with_transport(transport: Arc<dyn RuleTransport>) -> Self {
        Self { transport }
    }

    pub fn error_message(code: &str) -> String {
        match code {
            "password_rejected" => "解析密码已更新，请补充当前密码",
            "share_rejected" => "分享链接或提取码无效",
            "quota_exhausted" => "当前解析通道额度或频率受限，请稍后重试",
            "interaction_required" => "解析站要求额外验证，请切换通道或使用账号下载",
            _ => "当前解析通道暂时不可用，请稍后重试",
        }
        .to_string()
    }

    pub async fn execute(
        &self,
        rule: &ParserRule,
        operation: &str,
        input: Json,
        password: &str,
        device: &str,
    ) -> RuleResult<Json> {
        if rule.engine_version() == 4 {
            let mut engine = WorkflowEngine::with_transport(self.transport.clone());
            return engine
                .execute(rule, operation, input, password, device)
                .await;
        }
        if rule.runs_on_server() {
            return Err(ParserRuleError::new(
                "SERVER_EXECUTION_REQUIRED",
                "此通道需要通过后台解析任务执行",
            ));
        }
        if !matches!(operation, "list" | "download") {
            return Err(ParserRuleError::new("INVALID_OPERATION", "解析操作无效"));
        }
        let op = rule.operation(operation);
        let mut evaluator = RuleExpression::new();
        let budget = Instant::now();
        let mut files: Vec<Value> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut requests: i64 = 0;
        let paging = op.obj("pagination");
        let pages = if op.contains_key("pagination") {
            paging.integer_or("maxPages", 20)
        } else {
            1
        };
        let mut cursor: Value = paging
            .get("initialCursor")
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()));
        let mut last_cursor: Option<Value> = None;
        let steps: Vec<Json> = op.list("steps");
        for page in 1..=pages {
            let mut scope = Json::new();
            scope.insert("input".into(), Value::Object(input.clone()));
            let mut secret = Json::new();
            secret.insert("password".into(), Value::String(password.to_string()));
            scope.insert("secret".into(), Value::Object(secret));
            let mut device_map = Json::new();
            device_map.insert("id".into(), Value::String(device.to_string()));
            device_map.insert(
                "fingerprint".into(),
                Value::String(crypto::sha256_hex_str(device)),
            );
            scope.insert("device".into(), Value::Object(device_map));
            scope.insert("steps".into(), Value::Object(Json::new()));
            let mut page_scope = Json::new();
            page_scope.insert("number".into(), Value::Number(page.into()));
            page_scope.insert("cursor".into(), cursor.clone());
            scope.insert("page".into(), Value::Object(page_scope));
            for step in &steps {
                let outcome = self
                    .run_step(
                        rule,
                        operation,
                        device,
                        step,
                        &mut evaluator,
                        &mut scope,
                        &mut requests,
                        budget,
                    )
                    .await;
                if let Err(error) = outcome {
                    if step.boolean("optional") {
                        set_step(&mut scope, &step.str("id"), Value::Null);
                        continue;
                    }
                    if error.is_format() {
                        return Err(ParserRuleError::new(
                            "RULE_RESPONSE",
                            "解析站响应无法读取，请更新规则或切换通道",
                        ));
                    }
                    return Err(error);
                }
            }
            let result_value =
                evaluator.eval(op.get("result").unwrap_or(&Value::Null), &scope, 0)?;
            let result = as_json(&result_value);
            rule.validate_result(operation, &result, &input)?;
            if operation == "download" {
                return Ok(result);
            }
            let mut added = 0usize;
            for file in result.list("list") {
                if seen.insert(file.str("fs_id")) {
                    files.push(Value::Object(file));
                    added += 1;
                }
            }
            if files.len() > 10000 {
                return Err(ParserRuleError::new(
                    "RULE_BUDGET",
                    "分享目录文件过多，请缩小范围",
                ));
            }
            let more = op.contains_key("pagination")
                && evaluator.eval(
                    paging.get("hasMore").unwrap_or(&Value::Bool(false)),
                    &scope,
                    0,
                )? == Value::Bool(true);
            if !more {
                let mut out = result;
                out.insert("list".into(), Value::Array(files));
                return Ok(out);
            }
            let next_cursor =
                evaluator.eval(paging.get("nextCursor").unwrap_or(&Value::Null), &scope, 0)?;
            let stuck = !next_cursor.is_null() && last_cursor.as_ref() == Some(&next_cursor);
            if added == 0 || page == pages || stuck {
                return Err(ParserRuleError::new(
                    "RULE_PAGINATION",
                    "分页读取未完成，请更新规则或缩小范围",
                ));
            }
            last_cursor = Some(next_cursor.clone());
            cursor = next_cursor;
        }
        Err(ParserRuleError::new("RULE_PAGINATION", "分页读取未完成"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_step(
        &self,
        rule: &ParserRule,
        operation: &str,
        device: &str,
        step: &Json,
        evaluator: &mut RuleExpression,
        scope: &mut Json,
        requests: &mut i64,
        budget: Instant,
    ) -> RuleResult<()> {
        let id = step.str("id");
        if step.contains_key("when") {
            let when = step.get("when").cloned().unwrap_or(Value::Null);
            if evaluator.eval(&when, scope, 0)? != Value::Bool(true) {
                set_step(scope, &id, Value::Null);
                return Ok(());
            }
        }
        *requests += 1;
        if *requests > 40 || budget.elapsed().as_secs() >= 60 {
            return Err(ParserRuleError::new(
                "RULE_BUDGET",
                "解析请求超过时间或次数限制",
            ));
        }
        let mut url = step.str("url");
        let query_value = evaluator.eval(&step_value(step, "query"), scope, 0)?;
        let parameters = as_json(&query_value);
        if !parameters.is_empty() {
            url = query_json(&url, &parameters);
        }
        ParserRule::endpoint(&url, &rule.allowed_hosts())?;
        let headers_value = evaluator.eval(&step_value(step, "headers"), scope, 0)?;
        let evaluated_headers = as_json(&headers_value);
        let mut headers: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for (key, value) in evaluated_headers {
            let Some(text) = value.as_str() else {
                return Err(ParserRuleError::new("RULE_HEADER", "解析请求头无效"));
            };
            if !ParserRule::valid_header_str(text, 16000) {
                return Err(ParserRuleError::new("RULE_HEADER", "解析请求头无效"));
            }
            headers.insert(key, text.to_string());
        }
        let codec = step.str_or("codec", "json");
        let method = step.str("method");
        let body = if method == "GET" {
            None
        } else {
            let value = evaluator.eval(&step_value(step, "body"), scope, 0)?;
            Some(as_json(&value))
        };
        let options_value = evaluator.eval(&step_value(step, "options"), scope, 0)?;
        let options = as_json(&options_value);
        let (payload, extra) = ParserRuleCodecs::encode(&codec, body, &options, device)?;
        headers.extend(extra);
        if !headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("user-agent"))
        {
            headers.insert("User-Agent".to_string(), "Dart/3.13 (dart:io)".to_string());
        }
        if !headers.keys().any(|key| key.eq_ignore_ascii_case("accept")) {
            headers.insert("Accept".to_string(), "application/json".to_string());
        }
        let request_text = payload.as_ref().map(|payload| {
            if codec == "form" {
                form_json(payload)
            } else {
                serde_json::to_string(&Value::Object(payload.clone())).unwrap_or_default()
            }
        });
        let content_type = ParserRuleCodecs::request_content_type(&codec, &headers);
        let elapsed_secs = budget.elapsed().as_secs() as i64;
        let upper = (60 - elapsed_secs).max(1);
        let timeout_secs = step.integer_or("timeout", 15).clamp(1, upper);
        let response = match tokio::time::timeout(
            Duration::from_secs(timeout_secs as u64),
            self.transport.request(
                &method,
                &url,
                request_text.map(RequestBody::Text),
                &headers,
                false,
                Some(&content_type),
            ),
        )
        .await
        {
            Err(_) => return Err(ParserRuleError::new("RULE_NETWORK", "解析站响应超时")),
            Ok(Err(error)) => {
                return Err(ParserRuleError::new(
                    "RULE_NETWORK",
                    if error.is_cancelled() {
                        error.message
                    } else {
                        "解析站连接失败，请稍后重试".to_string()
                    },
                ))
            }
            Ok(Ok(response)) => response,
        };
        ParserSiteProtection::check(
            &response,
            &url,
            &rule.site_id(),
            operation,
            &id,
        )?;
        if response.status == 429 {
            return Err(ParserRuleError::new(
                "quota_exhausted",
                Self::error_message("quota_exhausted"),
            ));
        }
        if response.status >= 500 {
            return Err(ParserRuleError::new(
                "upstream_unavailable",
                Self::error_message("upstream_unavailable"),
            ));
        }
        if (300..400).contains(&response.status) {
            return Err(ParserRuleError::new(
                "RULE_REDIRECT",
                "解析接口已跳转，需要更新规则",
            ));
        }
        if response.body.len() > 1_048_576 {
            return Err(ParserRuleError::new("RULE_RESPONSE", "解析站响应过大"));
        }
        let data = ParserRuleCodecs::decode(&step.str_or("decode", "json"), &response.body)?;
        set_step(scope, &id, data.clone());
        scope.insert("last".into(), data);
        for error in step.list("errors") {
            let when = error.get("when").cloned().unwrap_or(Value::Null);
            if evaluator.eval(&when, scope, 0)? == Value::Bool(true) {
                let code = error.str("code");
                return Err(ParserRuleError::new(
                    code.clone(),
                    Self::error_message(&code),
                ));
            }
        }
        let success = if step.contains_key("success") {
            evaluator.eval(step.get("success").unwrap(), scope, 0)? == Value::Bool(true)
        } else {
            true
        };
        if !response.successful() || !success {
            return Err(ParserRuleError::new(
                "RULE_RESPONSE",
                "解析站响应与规则不一致，请稍后重试或切换通道",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use wenxi_core::error::{AppError, AppResult};
    use wenxi_core::json::as_json;
    use wenxi_http::HttpResult;

    struct Mock {
        result: Box<dyn Fn() -> AppResult<HttpResult> + Send + Sync>,
        seen: Mutex<Vec<(String, HashMap<String, String>)>>,
    }

    #[async_trait]
    impl RuleTransport for Mock {
        async fn request(
            &self,
            method: &str,
            url: &str,
            _body: Option<RequestBody>,
            headers: &HashMap<String, String>,
            _follow_redirects: bool,
            _content_type: Option<&str>,
        ) -> AppResult<HttpResult> {
            self.seen
                .lock()
                .unwrap()
                .push((format!("{method} {url}"), headers.clone()));
            (self.result)()
        }
    }

    fn v3_rule(step: Value, result: Value) -> ParserRule {
        ParserRule::from_json(&as_json(&json!({
            "schema": 1,
            "engine": 3,
            "siteId": "v3_test",
            "platform": "baidu",
            "name": "测试",
            "authMode": "password",
            "allowedHosts": ["api.example.com"],
            "downloadHosts": ["files.example.com"],
            "operations": {
                "list": {"steps": [step], "result": result},
                "download": {
                    "steps": [{"id": "link", "method": "GET", "url": "https://api.example.com/link"}],
                    "result": {"fs_id": {"$ref": "input.file.fs_id"}, "urls": [{"$ref": "last.url"}]}
                }
            }
        })))
        .unwrap()
    }

    fn response(data: Value) -> AppResult<HttpResult> {
        Ok(HttpResult::new(200, serde_json::to_string(&data).unwrap()))
    }

    #[tokio::test]
    async fn v3_executes_checkrand_and_uses_accept_header() {
        let mock = std::sync::Arc::new(Mock {
            result: Box::new(|| {
                response(json!({
                    "code": 200,
                    "data": {
                        "list": [{
                            "fs_id": "1",
                            "server_filename": "a.zip",
                            "isdir": 0,
                            "path": "/a.zip"
                        }]
                    }
                }))
            }),
            seen: Mutex::new(Vec::new()),
        });
        let rule = v3_rule(
            json!({
                "id": "load",
                "method": "POST",
                "url": "https://api.example.com/list",
                "codec": "checkrand",
                "body": {"parse_password": {"$ref": "secret.password"}, "page": {"$ref": "page.number"}}
            }),
            json!({"list": {"$ref": "last.data.list"}}),
        );
        let engine = ParserRuleEngine::with_transport(mock.clone());
        let input = as_json(&json!({}));
        let result = engine
            .execute(&rule, "list", input, "pw", "device")
            .await
            .unwrap();
        assert_eq!(result.get("list").unwrap().as_array().unwrap().len(), 1);
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1.get("Accept").map(String::as_str), Some("application/json"));
        assert_eq!(seen[0].1.get("User-Agent").map(String::as_str), Some("Dart/3.13 (dart:io)"));
    }

    #[tokio::test]
    async fn v3_maps_optional_steps_and_errors() {
        let mock = std::sync::Arc::new(Mock {
            result: Box::new(|| Ok(HttpResult::new(200, "not json"))),
            seen: Mutex::new(Vec::new()),
        });
        let rule = v3_rule(
            json!({
                "id": "load",
                "method": "GET",
                "url": "https://api.example.com/list",
                "optional": true,
                "decode": "text"
            }),
            json!({"list": {"$op": "list", "args": []}}),
        );
        let engine = ParserRuleEngine::with_transport(mock);
        let result = engine
            .execute(&rule, "list", as_json(&json!({})), "", "d")
            .await
            .unwrap();
        assert_eq!(result.get("list"), Some(&json!([])));

        let mock = std::sync::Arc::new(Mock {
            result: Box::new(|| Ok(HttpResult::new(200, "not json"))),
            seen: Mutex::new(Vec::new()),
        });
        let rule = v3_rule(
            json!({"id": "load", "method": "GET", "url": "https://api.example.com/list"}),
            json!({"list": {"$ref": "last.list"}}),
        );
        let engine = ParserRuleEngine::with_transport(mock);
        let error = engine
            .execute(&rule, "list", as_json(&json!({})), "", "d")
            .await
            .unwrap_err();
        assert_eq!(error.code, "RULE_RESPONSE");
        assert_eq!(error.message, "解析站响应无法读取，请更新规则或切换通道");
    }

    #[tokio::test]
    async fn server_rules_require_the_hub_job_protocol() {
        let rule = ParserRule::from_json(&as_json(&json!({
            "schema": 1,
            "engine": 2,
            "siteId": "mdx_convert",
            "name": "公益通道五",
            "authMode": "none",
            "allowedHosts": ["file.mdx.wang"],
            "downloadHosts": ["baidu.com"],
            "execution": {"type": "server", "adapter": "mdx_convert", "options": {}}
        })))
        .unwrap();
        let mock = std::sync::Arc::new(Mock {
            result: Box::new(|| Err(AppError::new("must not request"))),
            seen: Mutex::new(Vec::new()),
        });
        let engine = ParserRuleEngine::with_transport(mock);
        let error = engine
            .execute(&rule, "list", as_json(&json!({})), "", "d")
            .await
            .unwrap_err();
        assert_eq!(error.code, "SERVER_EXECUTION_REQUIRED");
        assert_eq!(error.message, "此通道需要通过后台解析任务执行");
    }
}
