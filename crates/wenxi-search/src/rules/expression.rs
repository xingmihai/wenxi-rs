//! Portable workflow expressions (Dart `workflow_expression.dart`) plus the
//! shared v3 base evaluator (Dart `RuleExpression.eval`).

use std::sync::OnceLock;

use base64::Engine;
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde_json::{json, Map, Value};

use wenxi_core::json::Json;
use wenxi_core::login_crypto::LoginRsa;

use super::bigint::BigInt;
use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::rule::RuleExpression;

pub const EXTRA_OPERATIONS: [&str; 48] = [
    "call", "reduce", "filter", "get", "merge", "length", "isList", "isMap",
    "add", "sub", "mul", "div", "mod", "bitAnd", "bitOr", "bitXor", "shl", "shr",
    "lt", "le", "gt", "ge", "min", "max", "toRadix", "bytes", "utf8", "base64",
    "unbase64", "hex", "unhex", "urlEncode", "urlDecode", "jsonEncode",
    "jsonDecode", "hash", "hmac", "randomHex", "trim", "lower", "upper", "split",
    "join", "replace", "slice", "match", "aesCbc", "rsaEncrypt",
];

const NUMERIC_OPERATIONS: [&str; 17] = [
    "add", "sub", "mul", "div", "mod", "bitAnd", "bitOr", "bitXor", "shl", "shr",
    "lt", "le", "gt", "ge", "min", "max", "toRadix",
];

pub fn int512_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-?(?:[0-9]+|0x[0-9a-fA-F]+)$").unwrap())
}

pub fn base_int_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-?[0-9]{1,16}$").unwrap())
}

/// Virtual evaluator so base expressions can recursively dispatch into the
/// workflow evaluator (Dart's virtual `eval` method).
pub trait Evaluator {
    fn eval(&mut self, value: &Value, scope: &Json, depth: usize) -> RuleResult<Value>;
    fn remaining_mut(&mut self) -> &mut i64;
}

fn dart_equals(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(left), Some(right)) => left == right,
            _ => x.as_f64() == y.as_f64(),
        },
        (Value::String(x), Value::String(y)) => x == y,
        _ => false,
    }
}

fn bad(message: &str) -> ParserRuleError {
    ParserRuleError::new("RULE_EXPRESSION", message)
}

fn bad_default() -> ParserRuleError {
    bad("解析规则计算参数无效")
}

/// Dart `RuleExpression.eval` body.  Recursive calls go through the trait so a
/// `WorkflowExpression` receives its extra operations even when nested inside
/// a base operation's arguments.
pub fn eval_base<E: Evaluator + ?Sized>(
    ev: &mut E,
    value: &Value,
    scope: &Json,
    depth: usize,
) -> RuleResult<Value> {
    {
        let remaining = ev.remaining_mut();
        *remaining -= 1;
        if *remaining < 0 || depth > 24 {
            return Err(ParserRuleError::new("RULE_BUDGET", "解析规则计算超出限制"));
        }
    }
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ev.eval(item, scope, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if map.contains_key("$ref") {
                let path = map.get("$ref").and_then(|v| v.as_str()).unwrap_or("");
                return Ok(RuleExpression::path(scope, path));
            }
            if !map.contains_key("$op") {
                let mut out = Map::new();
                for (key, item) in map {
                    out.insert(key.clone(), ev.eval(item, scope, depth + 1)?);
                }
                return Ok(Value::Object(out));
            }
            let op = map.get("$op").and_then(|v| v.as_str()).unwrap_or("");
            let empty: Vec<Value> = Vec::new();
            let raw: &Vec<Value> = match map.get("args") {
                Some(Value::Array(items)) => items,
                _ => &empty,
            };
            let at = |index: usize| -> Value {
                raw.get(index).cloned().unwrap_or(Value::Null)
            };
            if op == "map" {
                let items = ev.eval(&at(0), scope, depth + 1)?;
                let Value::Array(items) = items else {
                    return Err(ParserRuleError::new(
                        "RULE_RESPONSE",
                        "解析规则未读取到文件列表",
                    ));
                };
                if items.len() > 10000 {
                    return Err(ParserRuleError::new(
                        "RULE_RESPONSE",
                        "解析规则未读取到文件列表",
                    ));
                }
                let template = at(1);
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let mut context = scope.clone();
                    context.insert("item".to_string(), item);
                    out.push(ev.eval(&template, &context, depth + 1)?);
                }
                return Ok(Value::Array(out));
            }
            if op == "if" {
                let condition = ev.eval(&at(0), scope, depth + 1)?;
                let branch = if condition == Value::Bool(true) { at(1) } else { at(2) };
                return ev.eval(&branch, scope, depth + 1);
            }
            let mut args = Vec::with_capacity(raw.len());
            for item in raw {
                args.push(ev.eval(item, scope, depth + 1)?);
            }
            let a = args.first().cloned().unwrap_or(Value::Null);
            let b = args.get(1).cloned().unwrap_or(Value::Null);
            match op {
                "coalesce" => Ok(args
                    .iter()
                    .find(|item| {
                        !item.is_null()
                            && !matches!(item, Value::String(text) if text.is_empty())
                    })
                    .cloned()
                    .unwrap_or(Value::Null)),
                "string" => Ok(Value::String(RuleExpression::text(&a))),
                "int" => {
                    if let Value::Number(number) = &a {
                        if number.is_i64() || number.is_u64() {
                            return Ok(a.clone());
                        }
                    }
                    if let Value::String(text) = &a {
                        if base_int_regex().is_match(text) {
                            if let Ok(parsed) = text.parse::<i64>() {
                                return Ok(json!(parsed));
                            }
                        }
                    }
                    Ok(json!(0))
                }
                "concat" => Ok(Value::String(
                    args.iter().map(RuleExpression::text).collect::<String>(),
                )),
                "eq" => {
                    let result = if matches!(a, Value::Bool(_) | Value::Null)
                        || matches!(b, Value::Bool(_) | Value::Null)
                    {
                        dart_equals(&a, &b)
                    } else {
                        RuleExpression::text(&a) == RuleExpression::text(&b)
                    };
                    Ok(Value::Bool(result))
                }
                "not" => Ok(Value::Bool(a != Value::Bool(true))),
                "and" => Ok(Value::Bool(args.iter().all(|v| *v == Value::Bool(true)))),
                "or" => Ok(Value::Bool(args.iter().any(|v| *v == Value::Bool(true)))),
                "contains" => {
                    let needle = RuleExpression::text(&b);
                    Ok(Value::Bool(
                        !needle.is_empty() && RuleExpression::text(&a).contains(&needle),
                    ))
                }
                "startsWith" => {
                    let prefix = RuleExpression::text(&b);
                    Ok(Value::Bool(
                        !prefix.is_empty() && RuleExpression::text(&a).starts_with(&prefix),
                    ))
                }
                "hostMatches" => {
                    Ok(Value::Bool(RuleExpression::host_matches(&a, &b)))
                }
                "cookieMerge" => {
                    let names = args.get(2).cloned().unwrap_or_else(|| json!([]));
                    Ok(Value::String(RuleExpression::merge_cookies(&a, &b, &names)?))
                }
                "first" => match a {
                    Value::Array(items) => Ok(items.first().cloned().unwrap_or(Value::Null)),
                    _ => Ok(Value::Null),
                },
                "list" => match a {
                    Value::Array(_) => Ok(a),
                    Value::Null => Ok(Value::Array(Vec::new())),
                    Value::String(text) if text.is_empty() => Ok(Value::Array(Vec::new())),
                    other => Ok(Value::Array(vec![other])),
                },
                _ => Err(ParserRuleError::new("RULE_ALGORITHM", "解析规则需要新版 App")),
            }
        }
        other => Ok(other.clone()),
    }
}

/// Dart `WorkflowExpression`.
#[derive(Debug, Clone)]
pub struct WorkflowExpression {
    pub remaining: i64,
    pub functions: Json,
}

impl WorkflowExpression {
    pub fn new(functions: Json) -> Self {
        Self { remaining: 100000, functions }
    }

    pub fn integer(value: &Value) -> RuleResult<BigInt> {
        let text = RuleExpression::text(value);
        if text.chars().count() > 160 || !int512_regex().is_match(&text) {
            return Err(bad_default());
        }
        let parsed = BigInt::parse(&text).ok_or_else(bad_default)?;
        if parsed.abs().bit_length() > 512 {
            return Err(bad_default());
        }
        Ok(parsed)
    }

    pub fn number(value: BigInt) -> RuleResult<Value> {
        if value.abs().bit_length() > 512 {
            return Err(bad("解析规则整数超出计算范围"));
        }
        let max_safe = BigInt::from_u64(9_007_199_254_740_991);
        if value.abs().cmp(&max_safe) != std::cmp::Ordering::Greater {
            Ok(json!(value.to_i64_wrapping()))
        } else {
            Ok(Value::String(value.to_string()))
        }
    }

    /// Bounded JSON decoder (Dart `WorkflowExpression.decodeJson`).
    pub fn decode_json(source: &str) -> Result<Value, String> {
        let mut nesting = 0i32;
        let mut quoted = false;
        let mut escaped = false;
        for unit in source.chars() {
            if quoted {
                if escaped {
                    escaped = false;
                } else if unit == '\\' {
                    escaped = true;
                } else if unit == '"' {
                    quoted = false;
                }
            } else if unit == '"' {
                quoted = true;
            } else if unit == '{' || unit == '[' {
                nesting += 1;
                if nesting >= 48 {
                    return Err("Workflow JSON nesting limit exceeded".to_string());
                }
            } else if unit == '}' || unit == ']' {
                nesting -= 1;
            }
        }
        serde_json::from_str::<Value>(source).map_err(|error| error.to_string())
    }

    pub fn byte_list(value: &Value) -> RuleResult<Vec<u8>> {
        match value {
            Value::String(text) => Ok(text.as_bytes().to_vec()),
            Value::Array(items) => {
                if items.len() > 65536 {
                    return Err(bad_default());
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Number(number) = item else {
                        return Err(bad_default());
                    };
                    let Some(value) = number
                        .as_i64()
                        .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok()))
                    else {
                        return Err(bad_default());
                    };
                    if !(0..=255).contains(&value) || number.is_f64() {
                        return Err(bad_default());
                    }
                    out.push(value as u8);
                }
                Ok(out)
            }
            _ => Err(bad_default()),
        }
    }

    fn bounded(value: Value) -> RuleResult<Value> {
        let too_large = match &value {
            Value::String(text) => text.len() > 1_048_576,
            Value::Array(items) => items.len() > 65536,
            Value::Object(map) => map.len() > 10000,
            _ => false,
        };
        if too_large {
            return Err(bad("解析规则中间结果过大"));
        }
        Ok(value)
    }

    /// RFC 3986 component encoding used by the `urlEncode` expression.
    pub fn encode_component(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for byte in value.as_bytes() {
            match *byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(*byte as char);
                }
                other => out.push_str(&format!("%{:02X}", other)),
            }
        }
        out
    }

    /// Dart `Uri.encodeQueryComponent` used by `form`/`query`: the
    /// component-unreserved set plus `!~*'()` stays literal and space becomes
    /// `+`.
    pub fn encode_query_component(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for byte in value.as_bytes() {
            match *byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!'
                | b'~' | b'*' | b'\'' | b'(' | b')' => out.push(*byte as char),
                b' ' => out.push('+'),
                other => out.push_str(&format!("%{:02X}", other)),
            }
        }
        out
    }

    pub fn percent_decode(value: &str) -> Result<String, String> {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err("invalid percent encoding".to_string());
                }
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => out.push((hi * 16 + lo) as u8),
                    _ => return Err("invalid percent encoding".to_string()),
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).map_err(|error| error.to_string())
    }

    fn call(&mut self, name: &str, args: &[Value], scope: &Json, depth: usize) -> RuleResult<Value> {
        let Some(function) = self.functions.get(name).cloned() else {
            return Err(bad("规则函数不存在"));
        };
        let mut context = scope.clone();
        context.insert("args".to_string(), Value::Array(args.to_vec()));
        self.eval(&function, &context, depth)
    }
}

impl Evaluator for WorkflowExpression {
    fn eval(&mut self, value: &Value, scope: &Json, depth: usize) -> RuleResult<Value> {
        let special = match value {
            Value::Object(map) => match map.get("$op").and_then(|v| v.as_str()) {
                Some(op) => {
                    EXTRA_OPERATIONS.contains(&op) || matches!(op, "and" | "or" | "coalesce")
                }
                None => false,
            },
            _ => false,
        };
        if !special {
            let result = eval_base(self, value, scope, depth)?;
            return Self::bounded(result);
        }
        {
            let remaining = self.remaining_mut();
            *remaining -= 1;
            if *remaining < 0 || depth > 24 {
                return Err(ParserRuleError::new("RULE_BUDGET", "解析规则计算超出限制"));
            }
        }
        let Value::Object(map) = value else {
            return Ok(Value::Null);
        };
        let op = map.get("$op").and_then(|v| v.as_str()).unwrap_or("");
        let raw: Vec<Value> = match map.get("args") {
            Some(Value::Array(items)) => items.clone(),
            _ => Vec::new(),
        };
        let at = |index: usize| -> Value { raw.get(index).cloned().unwrap_or(Value::Null) };

        if matches!(op, "and" | "or" | "coalesce") {
            for item in &raw {
                let evaluated = self.eval(item, scope, depth + 1)?;
                match op {
                    "and" => {
                        if evaluated != Value::Bool(true) {
                            return Self::bounded(Value::Bool(false));
                        }
                    }
                    "or" => {
                        if evaluated == Value::Bool(true) {
                            return Self::bounded(Value::Bool(true));
                        }
                    }
                    _ => {
                        if !evaluated.is_null()
                            && !matches!(&evaluated, Value::String(text) if text.is_empty())
                        {
                            return Self::bounded(evaluated);
                        }
                    }
                }
            }
            return Self::bounded(match op {
                "and" => Value::Bool(true),
                "or" => Value::Bool(false),
                _ => Value::Null,
            });
        }

        if op == "call" {
            let name_value = self.eval(&at(0), scope, depth + 1)?;
            let Some(name) = name_value.as_str().map(str::to_string) else {
                return Err(bad("规则函数不存在"));
            };
            if !self.functions.contains_key(&name) {
                return Err(bad("规则函数不存在"));
            }
            let mut call_args = Vec::with_capacity(raw.len().saturating_sub(1));
            for item in raw.iter().skip(1) {
                call_args.push(self.eval(item, scope, depth + 1)?);
            }
            let result = self.call(&name, &call_args, scope, depth + 1)?;
            return Self::bounded(result);
        }

        if op == "reduce" || op == "filter" {
            let items = self.eval(&at(0), scope, depth + 1)?;
            let Value::Array(items) = items else {
                return Err(bad_default());
            };
            if items.len() > 65536 {
                return Err(bad_default());
            }
            let mut acc = if op == "reduce" {
                self.eval(&at(1), scope, depth + 1)?
            } else {
                Value::Null
            };
            let mut out = Vec::new();
            let template = at(if op == "reduce" { 2 } else { 1 });
            for (index, item) in items.iter().enumerate() {
                let mut context = scope.clone();
                context.insert("item".to_string(), item.clone());
                context.insert("index".to_string(), json!(index));
                context.insert("acc".to_string(), acc.clone());
                let result = self.eval(&template, &context, depth + 1)?;
                if op == "reduce" {
                    acc = result;
                } else if result == Value::Bool(true) {
                    out.push(item.clone());
                }
            }
            return Self::bounded(if op == "reduce" {
                acc
            } else {
                Value::Array(out)
            });
        }

        let mut args = Vec::with_capacity(raw.len());
        for item in &raw {
            args.push(self.eval(item, scope, depth + 1)?);
        }
        let arg = |index: usize| -> Value {
            args.get(index).cloned().unwrap_or(Value::Null)
        };
        let a = arg(0);
        let b = arg(1);
        let c = arg(2);

        if NUMERIC_OPERATIONS.contains(&op) {
            let x = Self::integer(&a)?;
            let y = Self::integer(&b)?;
            if matches!(op, "div" | "mod") && y.is_zero() {
                return Err(bad_default());
            }
            if matches!(op, "shl" | "shr")
                && (y.is_negative() || y.cmp(&BigInt::from_u64(512)) == std::cmp::Ordering::Greater)
            {
                return Err(bad_default());
            }
            if op == "toRadix" {
                let base = y.to_i64_wrapping();
                let width = if c.is_null() {
                    0i64
                } else {
                    Self::integer(&c)?.to_i64_wrapping()
                };
                if !(2..=36).contains(&base) || !(0..=512).contains(&width) {
                    return Err(bad_default());
                }
                let text = x.to_radix_string(base as u32);
                let width = width as usize;
                let padded = if text.chars().count() < width {
                    format!("{}{}", "0".repeat(width - text.chars().count()), text)
                } else {
                    text
                };
                return Self::bounded(Value::String(padded));
            }
            let result = match op {
                "lt" => Value::Bool(x.cmp(&y) == std::cmp::Ordering::Less),
                "le" => Value::Bool(x.cmp(&y) != std::cmp::Ordering::Greater),
                "gt" => Value::Bool(x.cmp(&y) == std::cmp::Ordering::Greater),
                "ge" => Value::Bool(x.cmp(&y) != std::cmp::Ordering::Less),
                "add" => Self::number(x.add(&y))?,
                "sub" => Self::number(x.sub(&y))?,
                "mul" => Self::number(x.mul(&y))?,
                "div" => Self::number(
                    x.div_rem_trunc(&y)
                        .map(|(quotient, _)| quotient)
                        .unwrap_or_else(BigInt::zero),
                )?,
                "mod" => Self::number(x.rem_euclid(&y.abs()))?,
                "bitAnd" => Self::number(x.bit_and(&y))?,
                "bitOr" => Self::number(x.bit_or(&y))?,
                "bitXor" => Self::number(x.bit_xor(&y))?,
                "shl" => Self::number(x.shl(y.to_usize_clamped(512)))?,
                "shr" => Self::number(x.shr(y.to_usize_clamped(512)))?,
                "min" => Self::number(if x.cmp(&y) == std::cmp::Ordering::Less { x } else { y })?,
                "max" => Self::number(if x.cmp(&y) == std::cmp::Ordering::Greater { x } else { y })?,
                _ => return Err(bad_default()),
            };
            return Self::bounded(result);
        }

        let text_a = RuleExpression::text(&a);
        let text_b = RuleExpression::text(&b);
        let result: Value = match op {
            "get" => {
                let mut found = match &a {
                    Value::Object(map) => map.get(&text_b).cloned().unwrap_or(Value::Null),
                    Value::Array(items) => match text_b.trim().parse::<usize>() {
                        Ok(index) if index < items.len() => items[index].clone(),
                        _ => Value::Null,
                    },
                    _ => Value::Null,
                };
                if found.is_null() {
                    found = c.clone();
                }
                found
            }
            "merge" => {
                let mut merged = Map::new();
                for item in &args {
                    let Value::Object(map) = item else {
                        return Err(bad_default());
                    };
                    for (key, value) in map {
                        merged.insert(key.clone(), value.clone());
                    }
                }
                Value::Object(merged)
            }
            "length" => {
                let length = match &a {
                    Value::String(text) => text.chars().count(),
                    Value::Array(items) => items.len(),
                    Value::Object(map) => map.len(),
                    _ => 0,
                };
                json!(length)
            }
            "isList" => Value::Bool(matches!(a, Value::Array(_))),
            "isMap" => Value::Bool(matches!(a, Value::Object(_))),
            "bytes" => {
                if !b.is_null() && b != Value::String("utf8".to_string()) && b != Value::String("utf16".to_string()) {
                    return Err(bad_default());
                }
                if b == Value::String("utf16".to_string()) {
                    Value::Array(
                        text_a
                            .encode_utf16()
                            .map(|unit| json!(unit))
                            .collect(),
                    )
                } else {
                    Value::Array(
                        text_a.as_bytes().iter().map(|byte| json!(*byte)).collect(),
                    )
                }
            }
            "utf8" => {
                let bytes = Self::byte_list(&a)?;
                Value::String(
                    String::from_utf8(bytes)
                        .map_err(|error| ParserRuleError::format(error.to_string()))?,
                )
            }
            "base64" => Value::String(
                base64::engine::general_purpose::STANDARD.encode(Self::byte_list(&a)?),
            ),
            "unbase64" => {
                let encoded = text_a;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded.as_bytes())
                    .or_else(|_| {
                        base64::engine::general_purpose::STANDARD_NO_PAD
                            .decode(encoded.as_bytes())
                    })
                    .map_err(|error| ParserRuleError::format(error.to_string()))?;
                Value::Array(decoded.iter().map(|byte| json!(*byte)).collect())
            }
            "hex" => Value::String(hex::encode(Self::byte_list(&a)?)),
            "unhex" => {
                if text_a.len() % 2 != 0
                    || text_a.len() > 131072
                    || !text_a.chars().all(|ch| ch.is_ascii_hexdigit())
                {
                    return Err(bad_default());
                }
                let bytes = text_a
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|pair| {
                        u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16)
                            .unwrap_or(0)
                    })
                    .collect::<Vec<u8>>();
                Value::Array(bytes.iter().map(|byte| json!(*byte)).collect())
            }
            "urlEncode" => Value::String(Self::encode_component(&text_a)),
            "urlDecode" => Value::String(
                Self::percent_decode(&text_a).map_err(ParserRuleError::format)?,
            ),
            "jsonEncode" => Value::String(
                serde_json::to_string(&a).map_err(|error| ParserRuleError::format(error.to_string()))?,
            ),
            "jsonDecode" => Self::decode_json(&text_a).map_err(ParserRuleError::format)?,
            "hash" => {
                let data = Self::byte_list(&b)?;
                let digest = crypto::digest(&text_a, &data)
                    .ok_or_else(|| bad("规则使用了未支持的摘要算法"))?;
                Value::String(hex::encode(digest))
            }
            "hmac" => {
                let data = Self::byte_list(&b)?;
                let key = Self::byte_list(&c)?;
                let mac = crypto::hmac(&text_a, &key, &data)
                    .ok_or_else(|| bad("规则使用了未支持的摘要算法"))?;
                Value::String(hex::encode(mac))
            }
            "randomHex" => {
                let count = Self::integer(&a)?.to_i64_wrapping();
                if !(1..=64).contains(&count) {
                    return Err(bad_default());
                }
                Value::String(hex::encode(crypto::random_bytes(count as usize)))
            }
            "trim" => Value::String(text_a.trim().to_string()),
            "lower" => Value::String(text_a.to_lowercase()),
            "upper" => Value::String(text_a.to_uppercase()),
            "split" => {
                if text_b.is_empty() {
                    return Err(bad_default());
                }
                Value::Array(
                    text_a
                        .split(&text_b)
                        .map(|part| Value::String(part.to_string()))
                        .collect(),
                )
            }
            "join" => {
                let Value::Array(items) = &a else {
                    return Err(bad_default());
                };
                Value::String(
                    items
                        .iter()
                        .map(RuleExpression::text)
                        .collect::<Vec<_>>()
                        .join(&text_b),
                )
            }
            "replace" => {
                if text_b.is_empty() {
                    return Err(bad_default());
                }
                Value::String(text_a.replace(&text_b, &RuleExpression::text(&c)))
            }
            "slice" => {
                let start_big = Self::integer(&b)?;
                let count_big = if c.is_null() {
                    None
                } else {
                    Some(Self::integer(&c)?)
                };
                match &a {
                    Value::Array(values) => {
                        let start = start_big.to_usize_clamped(values.len());
                        let count_value = count_big
                            .clone()
                            .unwrap_or_else(|| BigInt::from_u64((values.len() - start) as u64));
                        if count_value.is_negative() {
                            return Err(bad_default());
                        }
                        let count = count_value.to_usize_clamped(values.len());
                        let end = values.len().min(start + count);
                        Value::Array(values[start..end].to_vec())
                    }
                    _ => {
                        let runes: Vec<char> = text_a.chars().collect();
                        let start = start_big.to_usize_clamped(runes.len());
                        let count_value = count_big
                            .clone()
                            .unwrap_or_else(|| BigInt::from_u64((runes.len() - start) as u64));
                        if count_value.is_negative() {
                            return Err(bad_default());
                        }
                        let count = count_value.to_usize_clamped(runes.len());
                        let end = runes.len().min(start + count);
                        Value::String(runes[start..end].iter().collect())
                    }
                }
            }
            "match" => {
                if text_b.chars().count() > 512 || text_a.chars().count() > 16384 {
                    return Err(bad_default());
                }
                let pattern = FancyRegex::new(&text_b)
                    .map_err(|error| ParserRuleError::format(error.to_string()))?;
                let group = if c.is_null() {
                    0i64
                } else {
                    Self::integer(&c)?.to_i64_wrapping()
                };
                if !(0..=32).contains(&group) {
                    return Err(bad_default());
                }
                let captures = pattern
                    .captures(&text_a)
                    .map_err(|error| ParserRuleError::format(error.to_string()))?;
                let matched = captures
                    .and_then(|caps| caps.get(group as usize).map(|m| m.as_str().to_string()))
                    .unwrap_or_default();
                Value::String(matched)
            }
            "aesCbc" => {
                let mode = text_a;
                let plain = Self::byte_list(&b)?;
                let key = Self::byte_list(&c)?;
                let iv = Self::byte_list(&arg(3))?;
                if !matches!(mode.as_str(), "encrypt" | "decrypt")
                    || !matches!(key.len(), 16 | 24 | 32)
                    || iv.len() != 16
                {
                    return Err(bad_default());
                }
                let output = crypto::aes_cbc(mode == "encrypt", &plain, &key, &iv)
                    .ok_or_else(bad_default)?;
                Value::Array(output.iter().map(|byte| json!(*byte)).collect())
            }
            "rsaEncrypt" => {
                let pem = text_b;
                if !pem.contains("-----BEGIN PUBLIC KEY-----")
                    && !pem.contains("-----BEGIN RSA PUBLIC KEY-----")
                {
                    return Err(bad_default());
                }
                let key = LoginRsa::new(&pem)
                    .map_err(|error| ParserRuleError::format(error.message))?;
                let encrypted = key
                    .encrypt(&text_a)
                    .map_err(|error| ParserRuleError::format(error.message))?;
                Value::String(encrypted)
            }
            _ => return Err(bad_default()),
        };
        Self::bounded(result)
    }

    fn remaining_mut(&mut self) -> &mut i64 {
        &mut self.remaining
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expr() -> WorkflowExpression {
        WorkflowExpression::new(Json::new())
    }

    fn eval(value: Value) -> Value {
        let mut evaluator = expr();
        evaluator.eval(&value, &Json::new(), 0).unwrap()
    }

    #[test]
    fn arithmetic_and_bitwise_vectors() {
        assert_eq!(
            eval(json!({"$op": "mul", "args": ["18446744073709551615", "18446744073709551615"]})),
            json!("340282366920938463426481119284349108225")
        );
        assert_eq!(
            eval(json!({"$op": "toRadix", "args": [
                {"$op": "bitAnd", "args": [-1, "0xffffffffffffffff"]}, 16, 16
            ]})),
            json!("ffffffffffffffff")
        );
        assert_eq!(eval(json!({"$op": "shr", "args": [-7, 1]})), json!(-4));
        assert_eq!(eval(json!({"$op": "div", "args": [-7, 2]})), json!(-3));
        assert_eq!(eval(json!({"$op": "mod", "args": [-7, 3]})), json!(2));
        assert_eq!(eval(json!({"$op": "lt", "args": [1, 2]})), json!(true));
    }

    #[test]
    fn hash_hmac_and_encoding_vectors() {
        assert_eq!(
            eval(json!({"$op": "hash", "args": ["sha256", "abc"]})),
            json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            eval(json!({"$op": "hmac", "args": [
                "sha256", "Hi There", [11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11]
            ]})),
            json!("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            eval(json!({"$op": "bytes", "args": ["A😀", "utf16"]})),
            json!([65, 55357, 56832])
        );
        assert_eq!(
            eval(json!({"$op": "utf8", "args": [
                {"$op": "unbase64", "args": [{"$op": "base64", "args": ["中文😀"]}]}
            ]})),
            json!("中文😀")
        );
        assert_eq!(
            eval(json!({"$op": "urlEncode", "args": ["a b/!'()*中文"]})),
            json!("a%20b%2F%21%27%28%29%2A%E4%B8%AD%E6%96%87")
        );
        assert_eq!(
            eval(json!({"$op": "slice", "args": ["A😀中文B", 1, 3]})),
            json!("😀中文")
        );
        assert_eq!(
            eval(json!({"$op": "match", "args": [
                "var token=\"abc-123\";", "token=\"([A-Za-z0-9-]+)\"", 1
            ]})),
            json!("abc-123")
        );
        assert_eq!(
            eval(json!({"$op": "slice", "args": ["hello", 1, "999999999999999999999"]})),
            json!("ello")
        );
    }

    #[test]
    fn lazy_branches_and_json_helpers() {
        assert_eq!(
            eval(json!({"$op": "if", "args": [true, "ok", {"$op": "div", "args": [1, 0]}]})),
            json!("ok")
        );
        assert_eq!(
            eval(json!({"$op": "and", "args": [false, {"$op": "div", "args": [1, 0]}]})),
            json!(false)
        );
        assert_eq!(
            eval(json!({"$op": "isMap", "args": [{"$op": "jsonDecode", "args": ["{}"]}]})),
            json!(true)
        );
        assert_eq!(
            eval(json!({"$op": "jsonEncode", "args": [
                {"$op": "jsonDecode", "args": ["{\"0\":\"a\",\"1\":\"b\"}"]}
            ]})),
            json!("{\"0\":\"a\",\"1\":\"b\"}")
        );
        assert!(WorkflowExpression::decode_json(&format!(
            "{}0{}",
            "[".repeat(47),
            "]".repeat(47)
        ))
        .is_ok());
        assert!(WorkflowExpression::decode_json(&format!(
            "{}0{}",
            "[".repeat(48),
            "]".repeat(48)
        ))
        .is_err());
    }

    #[test]
    fn aes_vectors_and_limits() {
        let cipher = eval(json!({"$op": "hex", "args": [
            {"$op": "slice", "args": [
                {"$op": "aesCbc", "args": [
                    "encrypt",
                    {"$op": "unhex", "args": ["6bc1bee22e409f96e93d7e117393172a"]},
                    {"$op": "unhex", "args": ["2b7e151628aed2a6abf7158809cf4f3c"]},
                    {"$op": "unhex", "args": ["000102030405060708090a0b0c0d0e0f"]}
                ]},
                0, 16
            ]}
        ]}));
        assert_eq!(cipher, json!("7649abac8119b246cee98e9b12e9197d"));
        let mut evaluator = expr();
        assert_eq!(
            evaluator
                .eval(&json!({"$op": "shl", "args": [1, 600]}), &Json::new(), 0)
                .unwrap_err()
                .code,
            "RULE_EXPRESSION"
        );
        let too_large = BigInt::from_u64(1).shl(512);
        assert!(WorkflowExpression::integer(&json!(too_large.to_string())).is_err());
        let max_ok = BigInt::from_u64(1).shl(511);
        assert!(WorkflowExpression::integer(&json!(max_ok.to_string())).is_ok());
    }

    #[test]
    fn functions_and_reduce_vectors() {
        let mut functions = Json::new();
        functions.insert(
            "fnv64".into(),
            json!({"$op": "toRadix", "args": [
                {"$op": "reduce", "args": [
                    {"$op": "bytes", "args": [{"$ref": "args.0"}, "utf16"]},
                    "0xcbf29ce484222325",
                    {"$op": "bitAnd", "args": [
                        {"$op": "mul", "args": [
                            {"$op": "bitXor", "args": [{"$ref": "acc"}, {"$ref": "item"}]},
                            "0x100000001b3"
                        ]},
                        "0xffffffffffffffff"
                    ]}
                ]},
                16, 16
            ]}),
        );
        let mut evaluator = WorkflowExpression::new(functions);
        let result = evaluator
            .eval(&json!({"$op": "call", "args": ["fnv64", "hello"]}), &Json::new(), 0)
            .unwrap();
        assert_eq!(result, json!("a430d84680aabd0b"));
        let filtered = eval(json!({"$op": "map", "args": [
            {"$op": "filter", "args": [
                [{"id": "a", "ok": true}, {"id": "b", "ok": false}],
                {"$ref": "item.ok"}
            ]},
            {"$ref": "item.id"}
        ]}));
        assert_eq!(filtered, json!(["a"]));
    }
}

#[cfg(test)]
mod fixture_check {
    use super::*;
    use serde_json::Value;

    #[test]
    fn matches_dart_workflow_vectors() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/workflow-v4.json"
        );
        let text = std::fs::read_to_string(fixture).unwrap();
        let data: Value = serde_json::from_str(&text).unwrap();
        let functions = wenxi_core::json::as_json(&data["functions"]);
        let vectors = data["vectors"].as_array().unwrap();
        for vector in vectors {
            let name = vector["name"].as_str().unwrap_or("");
            let scope = wenxi_core::json::as_json(&vector["scope"]);
            let mut ev = WorkflowExpression::new(functions.clone());
            let result = ev
                .eval(&vector["expr"], &scope, 0)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(&result, &vector["expected"], "vector {name}");
        }
        // Full v4 rules validate and execute locally-shaped expressions.
        for (key, rule_value) in data["rules"].as_object().unwrap() {
            let rule_json = wenxi_core::json::as_json(rule_value);
            let rule = crate::rules::rule::ParserRule::from_json(&rule_json)
                .unwrap_or_else(|e| panic!("rule {key}: {e:?}"));
            assert!(!rule.runs_on_server());
            assert!(!rule.requires_password());
        }
    }
}
