//! Port of `lib/domain/tianyi_share.dart`.

use serde_json::Value;

use crate::json::{Json, JsonExt};

/// Public shares also return needAccessCode=1. shareType=1 explicitly permits
/// anonymous browsing; shareType=3 identifies protected shares.
pub fn tianyi_needs_access_code(info: &Json) -> bool {
    if info.integer("shareType") == 1 {
        return false;
    }
    if info.integer("shareType") == 3 {
        return true;
    }
    match info.get("needAccessCode") {
        Some(Value::Bool(true)) => true,
        Some(Value::String(value)) if value == "true" || value == "1" => true,
        Some(Value::Number(value)) => value
            .as_i64()
            .map(|number| number == 1)
            .or_else(|| value.as_f64().map(|number| number == 1.0))
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::tianyi_needs_access_code;
    use crate::json::as_json;
    use serde_json::json;

    #[test]
    fn respects_share_type_precedence() {
        assert!(!tianyi_needs_access_code(&as_json(&json!({"shareType": 1, "needAccessCode": 1}))));
        assert!(tianyi_needs_access_code(&as_json(&json!({"shareType": 3}))));
        assert!(tianyi_needs_access_code(&as_json(&json!({"needAccessCode": "1"}))));
        assert!(!tianyi_needs_access_code(&as_json(&json!({"needAccessCode": 0}))));
    }
}
