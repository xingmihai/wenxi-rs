//! Minimal port of `lib/diagnostics/app_log.dart` for the Rust crates.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::OnceLock;

use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct LogEvent {
    pub name: String,
    pub fields: HashMap<String, Value>,
}

fn events() -> &'static Mutex<Vec<LogEvent>> {
    static EVENTS: OnceLock<Mutex<Vec<LogEvent>>> = OnceLock::new();
    EVENTS.get_or_init(|| Mutex::new(Vec::new()))
}

pub struct DiagnosticLog;

impl DiagnosticLog {
    pub fn event(name: &str, fields: HashMap<String, Value>) {
        tracing::debug!(target: "wenxi.diagnostic", event = name, ?fields, "diagnostic event");
        if let Ok(mut guard) = events().lock() {
            guard.push(LogEvent { name: name.to_string(), fields });
            if guard.len() > 2000 {
                let drain = guard.len() - 2000;
                guard.drain(0..drain);
            }
        }
    }

    pub fn events() -> Vec<LogEvent> {
        events().lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn reference(value: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(value.as_bytes());
        hex::encode(&digest[..8])
    }

    pub fn clear() {
        if let Ok(mut guard) = events().lock() {
            guard.clear();
        }
    }
}

/// Build a field map from JSON-like pairs.
pub fn fields(pairs: &[(&str, Value)]) -> HashMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

#[allow(dead_code)]
fn _json_used() -> Value {
    json!(null)
}
