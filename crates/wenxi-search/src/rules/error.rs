//! Error types for the parser-rule engine.
//!
//! Dart throws `ParserRuleError(code, message)` (an `AppException`) for rule
//! failures, `FormatException` for malformed JSON/encoding data, and plain
//! `AppException` for a few hub-level checks.  Rust keeps the code so callers
//! can branch on `RULE_*` / `password_rejected` / `interaction_required`, and
//! uses the internal `RULE_FORMAT` code for Dart `FormatException` so the
//! engines can translate it into the same user-facing `RULE_RESPONSE` message.

use std::fmt;

use wenxi_core::error::AppError;

/// Internal code standing in for Dart's `FormatException`.
pub const RULE_FORMAT: &str = "RULE_FORMAT";

/// Dart `ParserRuleError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserRuleError {
    pub code: String,
    pub message: String,
}

impl ParserRuleError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }

    /// Dart `ParserRule.invalid(message)`.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("INVALID_RULE", message)
    }

    /// Dart `FormatException` stand-in.
    pub fn format(message: impl Into<String>) -> Self {
        Self::new(RULE_FORMAT, message)
    }

    pub fn is_format(&self) -> bool {
        self.code == RULE_FORMAT
    }

    /// Dart `ParserRuleError.suggestsRuleUpdate`.
    pub fn suggests_rule_update(&self) -> bool {
        matches!(
            self.code.as_str(),
            "RULE_RESPONSE"
                | "RULE_REDIRECT"
                | "RULE_PAGINATION"
                | "RULE_DOWNLOAD_URL"
                | "RULE_CHANGED"
        )
    }

    /// Dart `ParserPasswordRequired(siteId)`.
    pub fn password_required() -> Self {
        Self::new("PASSWORD_REQUIRED", "当前通道需要补充解析密码")
    }

    pub fn is_password_required(&self) -> bool {
        self.code == "PASSWORD_REQUIRED"
    }
}

impl fmt::Display for ParserRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ParserRuleError {}

impl From<ParserRuleError> for AppError {
    fn from(value: ParserRuleError) -> Self {
        AppError::new(value.message)
    }
}

pub type RuleResult<T> = Result<T, ParserRuleError>;
