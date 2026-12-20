//! Port of `lib/data/parser_rules/workflow.dart`: v4 workflow schema
//! validation and the local workflow execution engine.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_http::{JsonHttp, RequestBody};

use super::codecs::{form_json, query_json, ParserRuleCodecs};
use super::crypto;
use super::engine::ParserRuleEngine;
use super::error::{ParserRuleError, RuleResult};
use super::expression::{Evaluator, WorkflowExpression, EXTRA_OPERATIONS};
use super::http::RuleTransport;
use super::rule::{
    function_name_regex, header_name_regex, numeric_int, step_id_regex, strict_int, text_field,
    ParserRule, ERROR_CODES, FORBIDDEN_HEADERS, OPERATIONS,
};
use super::site_protection::ParserSiteProtection;

pub type NowFn = Arc<dyn Fn() -> i64 + Send + Sync>;
pub type DelayFn =
    Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

fn workflow_ref_regex() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(input|steps|secret|device|item|last|page|args|acc|index|clock|attempt|response|responses)(?:\.[A-Za-z0-9_-]+){0,16}$",
        )
        .unwrap()
    })
}

pub struct WorkflowSchema;

impl WorkflowSchema {
    pub const CAPABILITIES: [&str; 12] = [
        "dynamicRequests",
        "polling",
        "conditions",
        "functions",
        "integer512",
        "hash",
        "hmac",
        "aesCbc",
        "rsaEncrypt",
        "text",
        "sse",
        "scopedHeaders",
    ];

    fn range(value: Option<&Value>, default: i64, min: i64, max: i64) -> RuleResult<()> {
        let value = match value {
            None | Some(Value::Null) => json!(default),
            Some(value) => value.clone(),
        };
        let Some(number) = strict_int(Some(&value)) else {
            return Err(ParserRuleError::invalid("流程时间或次数限制无效"));
        };
        if number < min || number > max {
            return Err(ParserRuleError::invalid("流程时间或次数限制无效"));
        }
        Ok(())
    }

    pub fn validate(rule: &Json) -> RuleResult<()> {
        let functions = match rule.get("functions") {
            None | Some(Value::Null) => json!({}),
            Some(value) => value.clone(),
        };
        let Value::Object(function_map) = &functions else {
            return Err(ParserRuleError::invalid("规则函数配置无效"));
        };
        if function_map.len() > 32 {
            return Err(ParserRuleError::invalid("规则函数配置无效"));
        }
        for name in function_map.keys() {
            if !function_name_regex().is_match(name) {
                return Err(ParserRuleError::invalid("规则函数名无效"));
            }
        }
        let credentials_value = match rule.get("requestHeaders") {
            None | Some(Value::Null) => json!([]),
            Some(value) => value.clone(),
        };
        let credentials: Vec<String> = match &credentials_value {
            Value::Array(items)
                if items.len() <= 2
                    && items.iter().all(|item| {
                        matches!(item.as_str(), Some("Cookie") | Some("Authorization"))
                    }) =>
            {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            }
            _ => return Err(ParserRuleError::invalid("规则会话请求头无效")),
        };
        if !credentials.is_empty() {
            let allowed_hosts: Vec<String> = rule
                .get("allowedHosts")
                .and_then(|value| value.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let hosts_value = rule.get("requestCredentialHosts");
            let hosts_valid = match hosts_value {
                Some(Value::Array(items)) => {
                    !items.is_empty()
                        && items.len() <= 8
                        && items.iter().all(|item| match item {
                            Value::String(text) => allowed_hosts.contains(text),
                            _ => false,
                        })
                }
                _ => false,
            };
            if !hosts_valid {
                return Err(ParserRuleError::invalid("会话请求头必须限定原站域名"));
            }
        }

        let mut nodes: i64 = 0;
        validate_workflow_expression(&functions, 0, &mut nodes)?;
        validate_workflow_expression(
            rule.get("operations").unwrap_or(&Value::Null),
            0,
            &mut nodes,
        )?;

        let allowed_hosts: Vec<String> = rule
            .get("allowedHosts")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        for name in ["list", "download"] {
            let op = rule.obj("operations").obj(name);
            let steps_valid = match op.get("steps") {
                Some(Value::Array(items)) => !items.is_empty() && items.len() <= 24,
                _ => false,
            };
            if !steps_valid || !matches!(op.get("result"), Some(Value::Object(_))) {
                return Err(ParserRuleError::invalid("流程缺少步骤或结果映射"));
            }
            Self::range(op.get("timeout"), 120, 1, 300)?;
            Self::range(op.get("maxRequests"), 80, 1, 120)?;
            let steps = op
                .get("steps")
                .and_then(|value| value.as_array())
                .cloned()
                .unwrap_or_default();
            let mut ids: HashSet<String> = HashSet::new();
            for value in steps {
                let Value::Object(step_map) = value else {
                    return Err(ParserRuleError::invalid("流程步骤无效"));
                };
                let step = as_json(&Value::Object(step_map));
                let kind = text_field(&step, "type", "request");
                let id = step.str("id");
                if !step_id_regex().is_match(&id) || !ids.insert(id) {
                    return Err(ParserRuleError::invalid("流程步骤编号无效或重复"));
                }
                if !matches!(kind.as_str(), "request" | "value" | "delay") {
                    return Err(ParserRuleError::invalid("流程步骤类型不受支持"));
                }
                if (kind == "value" && !step.contains_key("value"))
                    || (kind == "delay" && !step.contains_key("milliseconds"))
                {
                    return Err(ParserRuleError::invalid("流程步骤缺少参数"));
                }
                if kind != "request" {
                    continue;
                }
                let method = step.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let url_value = step.get("url");
                if !matches!(method, "GET" | "POST")
                    || !matches!(url_value, Some(Value::String(_)) | Some(Value::Object(_)))
                {
                    return Err(ParserRuleError::invalid("流程请求格式无效"));
                }
                if let Some(Value::String(url)) = url_value {
                    ParserRule::endpoint(url, &allowed_hosts)?;
                }
                let codec = match step.get("codec") {
                    None | Some(Value::Null) => "json".to_string(),
                    Some(Value::String(text)) => text.clone(),
                    _ => String::new(),
                };
                let decode = match step.get("decode") {
                    None | Some(Value::Null) => "json".to_string(),
                    Some(Value::String(text)) => text.clone(),
                    _ => String::new(),
                };
                if !matches!(
                    codec.as_str(),
                    "json" | "form" | "checkrand" | "kdown_csrf" | "kdown_download"
                ) || !matches!(decode.as_str(), "json" | "text" | "sse" | "kdown")
                {
                    return Err(ParserRuleError::invalid("流程编码不受支持"));
                }
                if method == "GET" && codec != "json" {
                    return Err(ParserRuleError::invalid("GET 请求不能使用请求体算法"));
                }
                Self::range(step.get("timeout"), 30, 1, 60)?;
                if let Some(headers) = step.get("headers") {
                    if !headers.is_null() && !matches!(headers, Value::Object(_)) {
                        return Err(ParserRuleError::invalid("流程请求头无效"));
                    }
                }
                for key in step.obj("headers").keys() {
                    let declared = credentials
                        .iter()
                        .any(|header| header.eq_ignore_ascii_case(key));
                    if !header_name_regex().is_match(key)
                        || (FORBIDDEN_HEADERS.contains(&key.to_lowercase().as_str())
                            && !declared)
                    {
                        return Err(ParserRuleError::invalid("流程请求头未经声明"));
                    }
                }
                if step.contains_key("poll") {
                    let poll = step.get("poll");
                    let poll_valid = matches!(poll, Some(Value::Object(map)) if map.contains_key("until"));
                    if method != "GET" || !poll_valid {
                        return Err(ParserRuleError::invalid("仅 GET 查询步骤支持轮询"));
                    }
                    let poll = step.obj("poll");
                    Self::range(poll.get("maxAttempts"), 60, 1, 100)?;
                    Self::range(poll.get("intervalMs"), 1500, 250, 10000)?;
                }
                let errors_value = match step.get("errors") {
                    None | Some(Value::Null) => json!([]),
                    Some(value) => value.clone(),
                };
                let errors = match errors_value {
                    Value::Array(items) if items.len() <= 32 => items,
                    _ => return Err(ParserRuleError::invalid("流程错误判断无效")),
                };
                for error in errors {
                    let Value::Object(error_map) = error else {
                        return Err(ParserRuleError::invalid("流程错误判断无效"));
                    };
                    let code = error_map.get("code").and_then(|v| v.as_str()).unwrap_or("");
                    if !error_map.contains_key("when") || !ERROR_CODES.contains(&code) {
                        return Err(ParserRuleError::invalid("流程错误判断无效"));
                    }
                }
                let on_error_value = match step.get("onError") {
                    None | Some(Value::Null) => json!([]),
                    Some(value) => value.clone(),
                };
                let on_error = match on_error_value {
                    Value::Array(items) if items.len() <= 8 => items,
                    _ => return Err(ParserRuleError::invalid("备用流程错误条件无效")),
                };
                for code in on_error {
                    let valid = matches!(
                        code.as_str(),
                        Some("RULE_NETWORK") | Some("RULE_RESPONSE") | Some("RULE_REDIRECT")
                    ) || code
                        .as_str()
                        .map(|code| ERROR_CODES.contains(&code))
                        .unwrap_or(false);
                    if !valid {
                        return Err(ParserRuleError::invalid("备用流程错误条件无效"));
                    }
                }
            }
            if op.contains_key("pagination") {
                if name != "list" || !matches!(op.get("pagination"), Some(Value::Object(_))) {
                    return Err(ParserRuleError::invalid("分页只能用于列表"));
                }
                let pagination = op.obj("pagination");
                Self::range(pagination.get("maxPages"), 20, 1, 50)?;
            }
        }
        Ok(())
    }
}

fn validate_workflow_expression(
    value: &Value,
    depth: i64,
    nodes: &mut i64,
) -> RuleResult<()> {
    *nodes += 1;
    if *nodes > 12000 || depth > 40 {
        return Err(ParserRuleError::invalid("规则表达式过于复杂"));
    }
    match value {
        Value::String(text) => {
            if text.len() > 16384 {
                return Err(ParserRuleError::invalid("规则文本过长"));
            }
        }
        Value::Array(items) => {
            for item in items {
                validate_workflow_expression(item, depth + 1, nodes)?;
            }
        }
        Value::Object(map) => {
            if map.contains_key("$ref") {
                let reference = map.get("$ref");
                let valid = map.len() == 1
                    && matches!(reference, Some(Value::String(text)) if workflow_ref_regex().is_match(text));
                if !valid {
                    return Err(ParserRuleError::invalid("规则引用路径无效"));
                }
                return Ok(());
            }
            if let Some(op) = map.get("$op") {
                let op_name = op.as_str().unwrap_or("");
                let known =
                    OPERATIONS.contains(&op_name) || EXTRA_OPERATIONS.contains(&op_name);
                let args_valid =
                    matches!(map.get("args"), Some(Value::Array(args)) if args.len() <= 20);
                if !known || !args_valid {
                    return Err(ParserRuleError::invalid("规则表达式不受支持"));
                }
            }
            for (key, item) in map {
                if key.starts_with('$') && key != "$op" {
                    return Err(ParserRuleError::invalid("规则字段无效"));
                }
                validate_workflow_expression(item, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

struct StepContext<'a> {
    rule: &'a ParserRule,
    operation: &'a str,
    device: &'a str,
    step: &'a Json,
    poll: &'a Json,
    attempts: i64,
    budget: Instant,
    seconds: i64,
    started_ms: i64,
    step_started_ms: i64,
    max_requests: i64,
    id: &'a str,
}

fn set_step(scope: &mut Json, id: &str, value: Value) {
    if let Some(Value::Object(steps)) = scope.get_mut("steps") {
        steps.insert(id.to_string(), value);
    }
}

/// Dart `putIfAbsent(id, () => null)`: a skipped step keeps an earlier page's
/// result (for example a session token created on page 1).
fn put_step_if_absent(scope: &mut Json, id: &str, value: Value) {
    if let Some(Value::Object(steps)) = scope.get_mut("steps") {
        steps.entry(id.to_string()).or_insert(value);
    }
}

fn step_value(step: &Json, key: &str) -> Value {
    match step.get(key) {
        None | Some(Value::Null) => json!({}),
        Some(value) => value.clone(),
    }
}

/// Port of `WorkflowEngine`.
pub struct WorkflowEngine {
    transport: Arc<dyn RuleTransport>,
    now: NowFn,
    delay: DelayFn,
    pub trace: Vec<Json>,
}

impl WorkflowEngine {
    pub fn new(http: JsonHttp) -> Self {
        Self::with_transport(Arc::new(http))
    }

    pub fn with_transport(transport: Arc<dyn RuleTransport>) -> Self {
        Self {
            transport,
            now: Arc::new(|| chrono::Utc::now().timestamp_millis()),
            delay: Arc::new(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms)))),
            trace: Vec::new(),
        }
    }

    pub fn with_now(mut self, now: NowFn) -> Self {
        self.now = now;
        self
    }

    pub fn with_delay(mut self, delay: DelayFn) -> Self {
        self.delay = delay;
        self
    }

    /// Dart `WorkflowEngine.decode`.
    pub fn decode(codec: &str, text: &str) -> RuleResult<Value> {
        if codec == "json" {
            return WorkflowExpression::decode_json(text).map_err(ParserRuleError::format);
        }
        if codec != "sse" {
            return ParserRuleCodecs::decode(codec, text);
        }
        let normalized = text.replace("\r\n", "\n");
        let mut events: Vec<Value> = Vec::new();
        for frame in normalized.split("\n\n") {
            let data = frame
                .split('\n')
                .filter(|line| line.starts_with("data:"))
                .map(|line| line[5..].trim_start())
                .collect::<Vec<_>>()
                .join("\n");
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if events.len() >= 2000 {
                return Err(ParserRuleError::new("RULE_RESPONSE", "事件流过大"));
            }
            events.push(
                WorkflowExpression::decode_json(&data).map_err(ParserRuleError::format)?,
            );
        }
        let last = events.last().cloned().unwrap_or(Value::Null);
        let mut out = Json::new();
        out.insert("events".into(), Value::Array(events));
        out.insert("last".into(), last);
        Ok(Value::Object(out))
    }

    fn checkpoint(
        &self,
        budget: Instant,
        seconds: i64,
        started_ms: i64,
        scope: &mut Json,
    ) -> RuleResult<()> {
        if budget.elapsed().as_millis() as i64 >= seconds * 1000 {
            return Err(ParserRuleError::new("RULE_BUDGET", "原站处理超时，请稍后重试"));
        }
        let now_ms = (self.now)();
        let mut clock = Json::new();
        clock.insert("nowMs".into(), Value::Number(now_ms.into()));
        clock.insert("elapsedMs".into(), Value::Number((now_ms - started_ms).into()));
        scope.insert("clock".into(), Value::Object(clock));
        Ok(())
    }

    async fn pause(
        &self,
        ms: i64,
        budget: Instant,
        seconds: i64,
        started_ms: i64,
        scope: &mut Json,
    ) -> RuleResult<()> {
        if !(0..=10000).contains(&ms) {
            return Err(ParserRuleError::new("RULE_BUDGET", "流程等待时间无效"));
        }
        self.checkpoint(budget, seconds, started_ms, scope)?;
        let remaining = seconds * 1000 - budget.elapsed().as_millis() as i64;
        if ms >= remaining {
            return Err(ParserRuleError::new("RULE_BUDGET", "原站处理超时，请稍后重试"));
        }
        (self.delay)(ms as u64).await;
        self.checkpoint(budget, seconds, started_ms, scope)?;
        Ok(())
    }

    pub async fn execute(
        &mut self,
        rule: &ParserRule,
        operation: &str,
        input: Json,
        password: &str,
        device: &str,
    ) -> RuleResult<Json> {
        let mut trace = Vec::new();
        let result = self
            .execute_inner(rule, operation, input, password, device, &mut trace)
            .await;
        self.trace = trace;
        result
    }

    async fn execute_inner(
        &self,
        rule: &ParserRule,
        operation: &str,
        input: Json,
        password: &str,
        device: &str,
        trace: &mut Vec<Json>,
    ) -> RuleResult<Json> {
        if !matches!(operation, "list" | "download") {
            return Err(ParserRuleError::new("INVALID_OPERATION", "解析操作无效"));
        }
        let op = rule.operation(operation);
        let mut expr = WorkflowExpression::new(rule.json().obj("functions"));
        expr.remaining = 500000;
        let budget = Instant::now();
        let started_ms = (self.now)();
        let seconds = op.integer_or("timeout", 120);
        let max_requests = op.integer_or("maxRequests", 80);
        let mut requests: i64 = 0;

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
        scope.insert("responses".into(), Value::Object(Json::new()));

        let paging = op.obj("pagination");
        let mut files: Vec<Value> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let pages = if op.contains_key("pagination") {
            paging.integer_or("maxPages", 20)
        } else {
            1
        };
        let mut cursor: Value = paging
            .get("initialCursor")
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()));
        let mut previous_cursor: Option<Value> = None;
        let steps: Vec<Json> = op.list("steps");

        for page in 1..=pages {
            let mut page_scope = Json::new();
            page_scope.insert("number".into(), Value::Number(page.into()));
            page_scope.insert("cursor".into(), cursor.clone());
            scope.insert("page".into(), Value::Object(page_scope));
            for step in &steps {
                self.checkpoint(budget, seconds, started_ms, &mut scope)?;
                let id = step.str("id");
                let step_started_ms = budget.elapsed().as_millis() as i64;
                if step.contains_key("when") {
                    let when = step.get("when").cloned().unwrap_or(Value::Null);
                    if expr.eval(&when, &scope, 0)? != Value::Bool(true) {
                        put_step_if_absent(&mut scope, &id, Value::Null);
                        continue;
                    }
                }
                let kind = step.str_or("type", "request");
                if kind == "value" {
                    let value = step.get("value").cloned().unwrap_or(Value::Null);
                    let evaluated = expr.eval(&value, &scope, 0)?;
                    set_step(&mut scope, &id, evaluated);
                    continue;
                }
                if kind == "delay" {
                    let milliseconds = step.get("milliseconds").cloned().unwrap_or(Value::Null);
                    let evaluated = expr.eval(&milliseconds, &scope, 0)?;
                    let ms = WorkflowExpression::integer(&evaluated)?.to_i64_wrapping();
                    self.pause(ms, budget, seconds, started_ms, &mut scope).await?;
                    let clock = scope.get("clock").cloned().unwrap_or(Value::Null);
                    set_step(&mut scope, &id, clock);
                    continue;
                }
                let poll = step.obj("poll");
                let attempts = if step.contains_key("poll") {
                    poll.integer_or("maxAttempts", 60)
                } else {
                    1
                };
                let context = StepContext {
                    rule,
                    operation,
                    device,
                    step,
                    poll: &poll,
                    attempts,
                    budget,
                    seconds,
                    started_ms,
                    step_started_ms,
                    max_requests,
                    id: &id,
                };
                let step_result = self
                    .run_request_step(
                        &context,
                        &mut expr,
                        &mut scope,
                        &mut requests,
                        trace,
                    )
                    .await;
                if let Err(error) = step_result {
                    self.checkpoint(budget, seconds, started_ms, &mut scope)?;
                    let failure = if error.is_format() {
                        ParserRuleError::new("RULE_RESPONSE", "原站响应无法读取")
                    } else {
                        error
                    };
                    let caught: Vec<String> = match step.get("onError") {
                        Some(Value::Array(items)) => items
                            .iter()
                            .filter_map(|value| value.as_str().map(str::to_string))
                            .collect(),
                        _ => Vec::new(),
                    };
                    if caught.contains(&failure.code) {
                        let mut failed = Json::new();
                        failed.insert("failed".into(), Value::Bool(true));
                        failed.insert("code".into(), Value::String(failure.code));
                        set_step(&mut scope, &id, Value::Object(failed));
                    } else {
                        return Err(failure);
                    }
                }
            }
            self.checkpoint(budget, seconds, started_ms, &mut scope)?;
            let result_value =
                expr.eval(op.get("result").unwrap_or(&Value::Null), &scope, 0)?;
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
                return Err(ParserRuleError::new("RULE_BUDGET", "分享文件过多"));
            }
            if !op.contains_key("pagination") {
                return Ok(with_list(result, files));
            }
            let has_more = expr.eval(
                paging.get("hasMore").unwrap_or(&Value::Bool(false)),
                &scope,
                0,
            )?;
            if has_more != Value::Bool(true) {
                return Ok(with_list(result, files));
            }
            let next_cursor =
                expr.eval(paging.get("nextCursor").unwrap_or(&Value::Null), &scope, 0)?;
            let stuck = !next_cursor.is_null()
                && previous_cursor.as_ref() == Some(&next_cursor);
            if added == 0 || page == pages || stuck {
                return Err(ParserRuleError::new("RULE_PAGINATION", "分页未完成"));
            }
            previous_cursor = Some(next_cursor.clone());
            cursor = next_cursor;
        }
        Err(ParserRuleError::new("RULE_PAGINATION", "分页未完成"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_request_step(
        &self,
        ctx: &StepContext<'_>,
        expr: &mut WorkflowExpression,
        scope: &mut Json,
        requests: &mut i64,
        trace: &mut Vec<Json>,
    ) -> RuleResult<()> {
        for attempt in 1..=ctx.attempts {
            self.checkpoint(ctx.budget, ctx.seconds, ctx.started_ms, scope)?;
            scope.insert("attempt".into(), Value::Number(attempt.into()));
            *requests += 1;
            if *requests > ctx.max_requests {
                return Err(ParserRuleError::new("RULE_BUDGET", "解析请求次数达到限制"));
            }
            let url_value =
                expr.eval(ctx.step.get("url").unwrap_or(&Value::Null), scope, 0)?;
            let Some(raw_url) = url_value.as_str() else {
                return Err(ParserRuleError::new("RULE_RESPONSE", "规则请求地址无效"));
            };
            let mut url = raw_url.to_string();
            let query_value = expr.eval(&step_value(ctx.step, "query"), scope, 0)?;
            let parameters = as_json(&query_value);
            if !parameters.is_empty() {
                url = query_json(&url, &parameters);
            }
            ParserRule::endpoint(&url, &ctx.rule.allowed_hosts())?;
            let headers_value = expr.eval(&step_value(ctx.step, "headers"), scope, 0)?;
            let evaluated_headers = as_json(&headers_value);
            let host = Url::parse(&url)
                .ok()
                .and_then(|uri| uri.host_str().map(str::to_string))
                .unwrap_or_default();
            let credential_hosts: Vec<String> = ctx
                .rule
                .json()
                .get("requestCredentialHosts")
                .and_then(|value| value.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut headers: HashMap<String, String> = HashMap::new();
            for (key, value) in evaluated_headers {
                let Some(text) = value.as_str() else {
                    return Err(ParserRuleError::new("RULE_HEADER", "规则请求头无效"));
                };
                if !ParserRule::valid_header_str(text, 16000) {
                    return Err(ParserRuleError::new("RULE_HEADER", "规则请求头无效"));
                }
                if matches!(key.to_lowercase().as_str(), "cookie" | "authorization")
                    && !credential_hosts.contains(&host)
                {
                    return Err(ParserRuleError::new(
                        "RULE_HEADER",
                        "会话凭据与原站域名不匹配",
                    ));
                }
                headers.insert(key, text.to_string());
            }
            let codec = ctx.step.str_or("codec", "json");
            let method = ctx.step.str("method");
            let body = if method == "GET" {
                None
            } else {
                let value = expr.eval(&step_value(ctx.step, "body"), scope, 0)?;
                Some(as_json(&value))
            };
            let options_value = expr.eval(&step_value(ctx.step, "options"), scope, 0)?;
            let options = as_json(&options_value);
            let (payload, extra) =
                ParserRuleCodecs::encode(&codec, body, &options, ctx.device)?;
            headers.extend(extra);
            if !headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case("user-agent"))
            {
                headers.insert("User-Agent".to_string(), "Dart/3.13 (dart:io)".to_string());
            }
            let request_text = payload.as_ref().map(|payload| {
                if codec == "form" {
                    form_json(payload)
                } else {
                    serde_json::to_string(&Value::Object(payload.clone())).unwrap_or_default()
                }
            });
            let content_type = ParserRuleCodecs::request_content_type(&codec, &headers);
            let timeout_upper = ctx.seconds * 1000 - ctx.budget.elapsed().as_millis() as i64;
            let timeout_ms =
                (ctx.step.integer_or("timeout", 30) * 1000).clamp(1, timeout_upper.max(1));
            let response = match tokio::time::timeout(
                Duration::from_millis(timeout_ms as u64),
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
                Err(_) => {
                    return Err(ParserRuleError::new("RULE_NETWORK", "解析站响应超时"))
                }
                Ok(Err(error)) => {
                    return Err(ParserRuleError::new(
                        "RULE_NETWORK",
                        if error.is_cancelled() {
                            error.message
                        } else {
                            "解析站连接失败".to_string()
                        },
                    ))
                }
                Ok(Ok(response)) => response,
            };
            self.checkpoint(ctx.budget, ctx.seconds, ctx.started_ms, scope)?;
            ParserSiteProtection::check(
                &response,
                &url,
                &ctx.rule.site_id(),
                ctx.operation,
                ctx.id,
            )?;
            if response.status == 429 {
                return Err(ParserRuleError::new(
                    "quota_exhausted",
                    ParserRuleEngine::error_message("quota_exhausted"),
                ));
            }
            if response.status >= 500 {
                return Err(ParserRuleError::new(
                    "upstream_unavailable",
                    ParserRuleEngine::error_message("upstream_unavailable"),
                ));
            }
            if (300..400).contains(&response.status) {
                return Err(ParserRuleError::new(
                    "RULE_REDIRECT",
                    "原站接口已跳转，请更新规则",
                ));
            }
            if response.body.len() > 1_048_576 {
                return Err(ParserRuleError::new("RULE_RESPONSE", "原站响应过大"));
            }
            let data = Self::decode(&ctx.step.str_or("decode", "json"), &response.body)?;
            set_step(scope, ctx.id, data.clone());
            scope.insert("last".into(), data.clone());
            let mut response_scope = Json::new();
            response_scope.insert("status".into(), Value::Number(response.status.into()));
            let mut header_map = Map::new();
            for (key, values) in &response.headers {
                header_map.insert(
                    key.clone(),
                    Value::Array(
                        values.iter().map(|value| Value::String(value.clone())).collect(),
                    ),
                );
            }
            response_scope.insert("headers".into(), Value::Object(header_map));
            scope.insert("response".into(), Value::Object(response_scope.clone()));
            if let Some(Value::Object(responses)) = scope.get_mut("responses") {
                responses.insert(ctx.id.to_string(), Value::Object(response_scope));
            }
            for error in ctx.step.list("errors") {
                let when = error.get("when").cloned().unwrap_or(Value::Null);
                if expr.eval(&when, scope, 0)? == Value::Bool(true) {
                    let code = error.str("code");
                    return Err(ParserRuleError::new(
                        code.clone(),
                        ParserRuleEngine::error_message(&code),
                    ));
                }
            }
            let success = if ctx.step.contains_key("success") {
                expr.eval(ctx.step.get("success").unwrap(), scope, 0)? == Value::Bool(true)
            } else {
                true
            };
            if !response.successful() || !success {
                return Err(ParserRuleError::new(
                    "RULE_RESPONSE",
                    "原站响应与规则不一致",
                ));
            }
            let mut trace_entry = Json::new();
            trace_entry.insert("step".into(), Value::String(ctx.id.to_string()));
            trace_entry.insert("attempt".into(), Value::Number(attempt.into()));
            trace_entry.insert("status".into(), Value::Number(response.status.into()));
            trace_entry.insert(
                "elapsedMs".into(),
                Value::Number(
                    (ctx.budget.elapsed().as_millis() as i64 - ctx.step_started_ms).into(),
                ),
            );
            trace.push(trace_entry);
            let done = if !ctx.step.contains_key("poll") {
                true
            } else {
                expr.eval(
                    ctx.poll.get("until").unwrap_or(&Value::Null),
                    scope,
                    0,
                )? == Value::Bool(true)
            };
            if done {
                break;
            }
            if attempt == ctx.attempts {
                return Err(ParserRuleError::new(
                    "RULE_BUDGET",
                    "原站任务等待超时，请稍后重试",
                ));
            }
            let interval = ctx.poll.integer_or("intervalMs", 1500);
            self.pause(interval, ctx.budget, ctx.seconds, ctx.started_ms, scope)
                .await?;
        }
        Ok(())
    }
}

fn with_list(mut result: Json, files: Vec<Value>) -> Json {
    result.insert("list".into(), Value::Array(files));
    result
}

/// Re-exported helper for numeric default lookups shared with tests.
pub fn numeric_default(value: Option<&Value>, default: i64) -> i64 {
    numeric_int(value).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;
    use wenxi_core::error::{AppError, AppResult};
    use wenxi_core::json::as_json;
    use wenxi_http::HttpResult;

    struct MockTransport {
        handler: Box<
            dyn Fn(
                    &str,
                    &str,
                    Option<&RequestBody>,
                    &HashMap<String, String>,
                ) -> AppResult<HttpResult>
                + Send
                + Sync,
        >,
        calls: Mutex<Vec<String>>,
    }

    impl MockTransport {
        fn new(
            handler: impl Fn(
                    &str,
                    &str,
                    Option<&RequestBody>,
                    &HashMap<String, String>,
                ) -> AppResult<HttpResult>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self { handler: Box::new(handler), calls: Mutex::new(Vec::new()) })
        }
    }

    #[async_trait]
    impl RuleTransport for MockTransport {
        async fn request(
            &self,
            method: &str,
            url: &str,
            body: Option<RequestBody>,
            headers: &HashMap<String, String>,
            _follow_redirects: bool,
            _content_type: Option<&str>,
        ) -> AppResult<HttpResult> {
            let path = Url::parse(url)
                .map(|uri| uri.path().to_string())
                .unwrap_or_default();
            self.calls.lock().unwrap().push(format!("{method} {path}"));
            (self.handler)(method, url, body.as_ref(), headers)
        }
    }

    fn response(data: Value) -> HttpResult {
        HttpResult::new(200, serde_json::to_string(&data).unwrap())
    }

    fn simple_rule() -> Json {
        as_json(&json!({
            "schema": 1,
            "engine": 4,
            "siteId": "workflow_test",
            "platform": "baidu",
            "name": "测试",
            "authMode": "none",
            "allowedHosts": ["api.example.com"],
            "downloadHosts": ["files.example.com"],
            "operations": {
                "list": {
                    "steps": [
                        {"id": "load", "method": "GET", "url": "https://api.example.com/list"}
                    ],
                    "result": {"list": {"$ref": "last.files"}}
                },
                "download": {
                    "steps": [
                        {"id": "link", "method": "GET", "url": "https://api.example.com/link"}
                    ],
                    "result": {
                        "fs_id": {"$ref": "input.file.fs_id"},
                        "urls": [{"$ref": "last.url"}]
                    }
                }
            }
        }))
    }

    fn file() -> Value {
        json!({
            "fs_id": "file_1",
            "server_filename": "sample.zip",
            "size": 12,
            "isdir": 0,
            "path": "/sample.zip"
        })
    }

    fn immediate_delay() -> DelayFn {
        Arc::new(|_ms| Box::pin(async {}))
    }

    fn no_wait_engine(transport: Arc<dyn RuleTransport>) -> WorkflowEngine {
        WorkflowEngine::with_transport(transport).with_delay(immediate_delay())
    }

    #[tokio::test]
    async fn executes_list_and_download_with_default_headers() {
        let transport = MockTransport::new(|_method, url, _body, headers| {
            assert_eq!(headers.get("User-Agent").map(String::as_str), Some("Dart/3.13 (dart:io)"));
            assert!(!headers.contains_key("Accept"));
            if url.ends_with("/list") {
                Ok(response(json!({"files": [file()]})))
            } else {
                Ok(response(json!({"url": "https://files.example.com/a?sign=1"})))
            }
        });
        let rule = ParserRule::from_json(&simple_rule()).unwrap();
        let mut engine = no_wait_engine(transport.clone());
        let listing = engine
            .execute(&rule, "list", Json::new(), "", "d")
            .await
            .unwrap();
        assert_eq!(listing.get("list").and_then(|v| v.as_array()).map(|v| v.len()), Some(1));
        let input = as_json(&json!({"file": {"fs_id": "file_1", "server_filename": "sample.zip"}}));
        let download = engine
            .execute(&rule, "download", input, "", "d")
            .await
            .unwrap();
        assert_eq!(download.str("fs_id"), "file_1");
        assert_eq!(download.get("urls").unwrap(), &json!(["https://files.example.com/a?sign=1"]));
        assert_eq!(transport.calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn respects_lowercase_user_agent_and_posts_form() {
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"] = json!([{
            "id": "load",
            "method": "POST",
            "url": "https://api.example.com/list",
            "codec": "form",
            "headers": {"user-agent": "fixture-browser"},
            "body": {"page": 2}
        }]);
        let transport = MockTransport::new(|method, _url, body, headers| {
            assert_eq!(method, "POST");
            assert_eq!(headers.get("user-agent").map(String::as_str), Some("fixture-browser"));
            match body {
                Some(RequestBody::Text(text)) => assert_eq!(text, "page=2"),
                _ => panic!("missing body"),
            }
            Ok(response(json!({"files": [file()]})))
        });
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport);
        let listing = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap();
        assert_eq!(listing.get("list").unwrap().as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn polls_get_until_done_and_handles_errors() {
        let polls = Arc::new(Mutex::new(0));
        let polls_ref = polls.clone();
        let transport = MockTransport::new(move |_method, _url, _body, _headers| {
            let mut count = polls_ref.lock().unwrap();
            *count += 1;
            Ok(response(json!({"files": [file()], "done": *count >= 2})))
        });
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"][0]["poll"] = json!({
            "until": {"$ref": "last.done"},
            "maxAttempts": 3,
            "intervalMs": 250
        });
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport);
        engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap();
        assert_eq!(*polls.lock().unwrap(), 2);

        // POST polling is rejected by the schema.
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"][0]["method"] = json!("POST");
        raw.get_mut("operations").unwrap()["list"]["steps"][0]["poll"] =
            json!({"until": false, "maxAttempts": 2, "intervalMs": 250});
        assert_eq!(ParserRule::from_json(&raw).unwrap_err().code, "INVALID_RULE");
    }

    #[tokio::test]
    async fn on_error_catches_failed_step_without_retrying() {
        let transport = MockTransport::new(|_method, url, _body, _headers| {
            if url.ends_with("/primary") {
                Ok(HttpResult::new(200, "invalid JSON"))
            } else {
                Ok(response(json!({"files": [file()]})))
            }
        });
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"] = json!([
            {"id": "primary", "method": "GET", "url": "https://api.example.com/primary", "onError": ["RULE_RESPONSE"]},
            {"id": "backup", "method": "GET", "url": "https://api.example.com/backup", "when": {"$ref": "steps.primary.failed"}}
        ]);
        raw.get_mut("operations").unwrap()["list"]["result"] = json!({"list": {"$ref": "steps.backup.files"}});
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport.clone());
        let result = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap();
        assert_eq!(result.get("list").unwrap().as_array().unwrap().len(), 1);
        assert_eq!(transport.calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn maps_status_codes_and_error_rules() {
        let rule = ParserRule::from_json(&simple_rule()).unwrap();
        for (status, code) in [(429, "quota_exhausted"), (503, "upstream_unavailable"), (302, "RULE_REDIRECT")] {
            let transport = MockTransport::new(move |_, _, _, _| Ok(HttpResult::new(status, "{}")));
            let mut engine = no_wait_engine(transport);
            let error = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap_err();
            assert_eq!(error.code, code);
        }
        let transport = MockTransport::new(|_, _, _, _| {
            Ok(response(json!({"error": 1, "msg": "需要完成人机验证"})))
        });
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"][0]["errors"] = json!([
            {"when": {"$op": "contains", "args": [{"$ref": "last.msg"}, "人机"]}, "code": "interaction_required"}
        ]);
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport);
        let error = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap_err();
        assert_eq!(error.code, "interaction_required");
        assert_eq!(error.message, "解析站要求额外验证，请切换通道或使用账号下载");
    }

    #[tokio::test]
    async fn rejects_dynamic_host_before_requesting() {
        let transport = MockTransport::new(|_, _, _, _| Err(AppError::new("must not request")));
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"][0]["url"] = json!({"$ref": "input.url"});
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport.clone());
        let input = as_json(&json!({"url": "https://evil.example.net/"}));
        let error = engine.execute(&rule, "list", input, "", "d").await.unwrap_err();
        assert_eq!(error.code, "INVALID_RULE");
        assert!(transport.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pagination_keeps_session_and_rejects_stuck_cursor() {
        let transport = MockTransport::new(|_method, url, _body, _headers| {
            let parsed = Url::parse(url).unwrap();
            if parsed.path() == "/session" {
                return Ok(response(json!({"token": "one-session"})));
            }
            let pairs: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
            assert_eq!(pairs.get("session").map(String::as_str), Some("one-session"));
            let page: i64 = pairs.get("page").and_then(|v| v.parse().ok()).unwrap_or(0);
            Ok(response(json!({
                "files": [{
                    "fs_id": format!("file_{page}"),
                    "server_filename": "sample.zip",
                    "isdir": 0,
                    "path": "/sample.zip"
                }],
                "more": page < 3,
                "cursor": format!("next-{page}")
            })))
        });
        let mut raw = simple_rule();
        raw.get_mut("operations").unwrap()["list"]["steps"] = json!([
            {
                "id": "session",
                "method": "POST",
                "url": "https://api.example.com/session",
                "when": {"$op": "eq", "args": [{"$ref": "page.number"}, 1]}
            },
            {
                "id": "files",
                "method": "GET",
                "url": "https://api.example.com/files",
                "query": {"page": {"$ref": "page.number"}, "session": {"$ref": "steps.session.token"}}
            }
        ]);
        raw.get_mut("operations").unwrap()["list"]["pagination"] = json!({
            "maxPages": 3,
            "hasMore": {"$ref": "last.more"},
            "nextCursor": {"$ref": "last.cursor"}
        });
        raw.get_mut("operations").unwrap()["list"]["result"] = json!({"list": {"$ref": "last.files"}});
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport.clone());
        let result = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap();
        assert_eq!(result.get("list").unwrap().as_array().unwrap().len(), 3);
        assert_eq!(
            transport.calls.lock().unwrap().iter().filter(|c| *c == "POST /session").count(),
            1
        );

        raw.get_mut("operations").unwrap()["list"]["pagination"]["nextCursor"] = json!("stuck");
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport);
        let error = engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap_err();
        assert_eq!(error.code, "RULE_PAGINATION");
    }

    #[tokio::test]
    async fn declared_cookie_headers_are_scoped_to_credential_hosts() {
        let transport = MockTransport::new(|_, url, _, headers| {
            if url.ends_with("/session") {
                let mut map = HashMap::new();
                map.insert("x-cookie".to_string(), vec!["session=opaque".to_string()]);
                return Ok(HttpResult {
                    status: 200,
                    body: "{}".to_string(),
                    headers: map,
                });
            }
            assert_eq!(headers.get("Cookie").map(String::as_str), Some("session=opaque"));
            Ok(response(json!({"files": [file()]})))
        });
        let mut raw = simple_rule();
        raw.insert("requestHeaders".into(), json!(["Cookie"]));
        raw.insert("requestCredentialHosts".into(), json!(["api.example.com"]));
        raw.get_mut("operations").unwrap()["list"]["steps"] = json!([
            {"id": "session", "method": "GET", "url": "https://api.example.com/session"},
            {
                "id": "files",
                "method": "GET",
                "url": "https://api.example.com/files",
                "headers": {"Cookie": {"$ref": "responses.session.headers.x-cookie.0"}}
            }
        ]);
        raw.get_mut("operations").unwrap()["list"]["result"] = json!({"list": {"$ref": "steps.files.files"}});
        let rule = ParserRule::from_json(&raw).unwrap();
        let mut engine = no_wait_engine(transport);
        engine.execute(&rule, "list", Json::new(), "", "d").await.unwrap();

        raw.remove("requestHeaders");
        assert_eq!(ParserRule::from_json(&raw).unwrap_err().code, "INVALID_RULE");
    }

    #[test]
    fn decodes_sse_and_nested_json() {
        let decoded = WorkflowEngine::decode(
            "sse",
            "data: {\"step\":\r\ndata: \"done\"}\r\n\r\ndata: [DONE]\n\n",
        )
        .unwrap();
        assert_eq!(
            decoded,
            json!({"events": [{"step": "done"}], "last": {"step": "done"}})
        );
        let decoded = WorkflowEngine::decode("sse", "data: {\"a\":1}\n\ndata: {\"a\":2}\n\n").unwrap();
        assert_eq!(decoded.get("events").unwrap().as_array().unwrap().len(), 2);
        assert_eq!(decoded.get("last").unwrap(), &json!({"a": 2}));
        assert!(WorkflowEngine::decode("json", "{\"a\":1}").is_ok());
        assert_eq!(
            WorkflowEngine::decode("json", "bad").unwrap_err().code,
            "RULE_FORMAT"
        );
    }

    #[test]
    fn schema_rejects_oversized_and_unknown_constructs() {
        let mut raw = simple_rule();
        raw["operations"]["list"]["steps"][0]["type"] = json!("weird");
        assert_eq!(ParserRule::from_json(&raw).unwrap_err().code, "INVALID_RULE");

        let mut raw = simple_rule();
        raw["operations"]["list"]["steps"][0]["headers"] = json!({"Cookie": "x"});
        assert_eq!(ParserRule::from_json(&raw).unwrap_err().code, "INVALID_RULE");

        let mut raw = simple_rule();
        raw["operations"]["list"]["result"] = json!({"x": {"$ref": "accounts.baidu.cookie"}});
        assert_eq!(ParserRule::from_json(&raw).unwrap_err().code, "INVALID_RULE");
    }
}
