//! JSON helpers equivalent to `lib/core/json.dart`.

use serde_json::{Map, Value};

pub type Json = Map<String, Value>;

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        other => Some(other.to_string()),
    }
}

/// Dart `asJson(Object?)`: maps become objects, everything else is empty.
pub fn as_json(value: &Value) -> Json {
    match value {
        Value::Object(map) => map.clone(),
        _ => Json::new(),
    }
}

pub fn as_json_owned(value: Option<&Value>) -> Json {
    value.map(as_json).unwrap_or_default()
}

/// Dart `objects(Object?)`.
pub fn objects(value: &Value) -> Vec<Json> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_object().cloned())
            .collect(),
        _ => Vec::new(),
    }
}

/// Dart `strings(Object?)`.
pub fn strings(value: &Value) -> std::collections::HashMap<String, String> {
    as_json(value)
        .into_iter()
        .map(|(k, v)| (k, value_to_string(&v).unwrap_or_default()))
        .collect()
}

/// `asJson` on an optional key.
pub fn obj_of(value: &Value) -> Json {
    as_json(value)
}

pub trait JsonExt {
    /// Dart `str(key, fallback = '')`.
    fn str(&self, key: &str) -> String;
    fn str_or(&self, key: &str, fallback: &str) -> String;
    /// Dart `integer(key, fallback = 0)`.
    fn integer(&self, key: &str) -> i64;
    fn integer_or(&self, key: &str, fallback: i64) -> i64;
    /// Dart `number(key, fallback = 0)`.
    fn number(&self, key: &str) -> f64;
    /// Dart `boolean(key, fallback = false)`.
    fn boolean(&self, key: &str) -> bool;
    fn boolean_or(&self, key: &str, fallback: bool) -> bool;
    /// Dart `obj(key)`.
    fn obj(&self, key: &str) -> Json;
    /// Dart `list(key)` (array of objects).
    fn list(&self, key: &str) -> Vec<Json>;
    fn has(&self, key: &str) -> bool;
    fn get_value(&self, key: &str) -> Option<&Value>;
    fn strings(&self, key: &str) -> std::collections::HashMap<String, String>;
}

impl JsonExt for Json {
    fn str(&self, key: &str) -> String {
        self.get(key).and_then(value_to_string).unwrap_or_default()
    }

    fn str_or(&self, key: &str, fallback: &str) -> String {
        self.get(key)
            .and_then(value_to_string)
            .unwrap_or_else(|| fallback.to_string())
    }

    fn integer(&self, key: &str) -> i64 {
        self.integer_or(key, 0)
    }

    fn integer_or(&self, key: &str, fallback: i64) -> i64 {
        match self.get(key) {
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_u64().map(|v| v as i64))
                .or_else(|| n.as_f64().map(|v| v as i64))
                .unwrap_or(fallback),
            Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(fallback),
            Some(Value::Bool(b)) => {
                if *b {
                    1
                } else {
                    0
                }
            }
            _ => fallback,
        }
    }

    fn number(&self, key: &str) -> f64 {
        match self.get(key) {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
            Some(Value::Bool(b)) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            _ => 0.0,
        }
    }

    fn boolean(&self, key: &str) -> bool {
        self.boolean_or(key, false)
    }

    fn boolean_or(&self, key: &str, fallback: bool) -> bool {
        match self.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => match s.as_str() {
                "true" => true,
                "false" => false,
                _ => fallback,
            },
            Some(Value::Number(n)) => match n.as_f64() {
                Some(v) if v == 1.0 => true,
                Some(v) if v == 0.0 => false,
                _ => fallback,
            },
            _ => fallback,
        }
    }

    fn obj(&self, key: &str) -> Json {
        self.get(key).map(as_json).unwrap_or_default()
    }

    fn list(&self, key: &str) -> Vec<Json> {
        self.get(key).map(objects).unwrap_or_default()
    }

    fn has(&self, key: &str) -> bool {
        self.contains_key(key)
    }

    fn get_value(&self, key: &str) -> Option<&Value> {
        self.get(key)
    }

    fn strings(&self, key: &str) -> std::collections::HashMap<String, String> {
        self.get(key).map(strings).unwrap_or_default()
    }
}

/// Dart `form(...)`: key=value pairs joined by `&`, space encoded as `+`.
pub fn form(values: &[(&str, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in values {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

/// Dart `query(base, values)`.
pub fn query(base: &str, values: &[(&str, String)]) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", form(values))
}

/// Dart `encoded(value)`.
pub fn encoded<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// `json!`-like helper to build objects with mixed values.
pub fn map_from<I, K>(entries: I) -> Json
where
    I: IntoIterator<Item = (K, Value)>,
    K: Into<String>,
{
    entries.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

/// Serializes async mutations while allowing the next operation after a failure.
/// (Dart `AsyncGate`.)
#[derive(Default)]
pub struct AsyncGate {
    lock: tokio::sync::Mutex<()>,
}

impl AsyncGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn run<T, F, Fut>(&self, action: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let _guard = self.lock.lock().await;
        action().await
    }
}
